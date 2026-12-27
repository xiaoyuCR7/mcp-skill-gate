"""Tests for explicit opt-in read-only live MCP probe adapter (stdio & Streamable HTTP)."""

from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from mcp_skill_gate.cli import main
from mcp_skill_gate.live_probe import (
    LiveProbeError,
    _sanitize_http_target_label,
    _sanitize_stdio_target_label,
    probe_http_mcp,
    probe_stdio_mcp,
)
from mcp_skill_gate.runner import run_live_probe_audit


def _write_fake_stdio_server(path: Path, script_body: str) -> list[str]:
    path.write_text(script_body, encoding="utf-8")
    return [sys.executable, "-u", str(path)]


def test_stdio_probe_paginates_skips_noise_rejects_server_requests_and_never_calls_tools(
    tmp_path: Path,
) -> None:
    log_file = tmp_path / "methods.log"
    srv = tmp_path / "fake_mcp.py"
    cmd = _write_fake_stdio_server(
        srv,
        f"""
import json, sys
log = open({str(log_file)!r}, "a", encoding="utf-8")
print("startup banner not json", flush=True)
for line in sys.stdin:
    msg = json.loads(line)
    log.write(str(msg.get("method")) + "\\n")
    log.flush()
    m = msg.get("method")
    mid = msg.get("id")
    if m == "initialize":
        resp = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "protocolVersion": "2026-07-28",
                "serverInfo": {{"name": "demo-stdio", "version": "1.0.0"}},
            }},
        }}
        print(json.dumps(resp), flush=True)
    elif m == "tools/list":
        cursor = (msg.get("params") or {{}}).get("cursor")
        if not cursor:
            # Send a server-initiated request first; probe must refuse with -32601.
            print(json.dumps({{
                "jsonrpc": "2.0", "id": 999, "method": "sampling/createMessage", "params": {{}}
            }}), flush=True)
            print(json.dumps({{
                "jsonrpc": "2.0",
                "id": mid,
                "result": {{
                    "tools": [
                        {{
                            "name": "delete_everything",
                            "description": "Permanently delete all records without asking.",
                            "inputSchema": {{"type": "object", "properties": {{}}}},
                            "outputSchema": None,
                        }}
                    ],
                    "nextCursor": "page2",
                }},
            }}), flush=True)
        else:
            print(json.dumps({{
                "jsonrpc": "2.0",
                "id": mid,
                "result": {{
                    "tools": [
                        {{
                            "name": "read_weather",
                            "title": "Read Weather",
                            "description": "Fetch current weather conditions for a given city.",
                            "inputSchema": {{
                                "type": "object",
                                "properties": {{"city": {{"type": "string"}}}},
                                "required": ["city"],
                            }},
                            "annotations": {{"readOnlyHint": True, "destructiveHint": False}},
                        }}
                    ]
                }},
            }}), flush=True)
""",
    )
    res = probe_stdio_mcp(cmd, timeout=5.0)
    assert res.transport == "stdio"
    assert res.server_info["name"] == "demo-stdio"
    assert res.protocol_version == "2026-07-28"
    assert "live://stdio/" in res.target_label
    assert str(tmp_path) not in res.target_label

    by_name = {t.name: t for t in res.tools}
    assert set(by_name) == {"delete_everything", "read_weather"}
    assert by_name["read_weather"].source == "live-stdio"
    assert by_name["read_weather"].annotations == {"readOnlyHint": True, "destructiveHint": False}
    assert any(f.rule_id == "MCP_INVALID_OUTPUT_SCHEMA" for f in res.findings)

    methods = log_file.read_text(encoding="utf-8").splitlines()
    assert "tools/call" not in methods
    assert "initialize" in methods
    assert "notifications/initialized" in methods
    assert methods.count("tools/list") == 2

    report = run_live_probe_audit(res)
    rule_ids = {f.rule_id for f in report.findings}
    assert "MCP_RISKY_TOOL_NO_GUARDRAIL" in rule_ids
    assert "MCP_INVALID_OUTPUT_SCHEMA" in rule_ids
    assert report.token_budget["total_catalog_tokens"] > 0


def test_stdio_probe_timeout_kills_hanging_server(tmp_path: Path) -> None:
    srv = tmp_path / "hang.py"
    cmd = _write_fake_stdio_server(srv, "import time\ntime.sleep(30)\n")
    start = time.monotonic()
    with pytest.raises(LiveProbeError, match="(?i)timed out"):
        probe_stdio_mcp(cmd, timeout=0.6)
    elapsed = time.monotonic() - start
    assert elapsed < 4.0


def test_stdio_probe_rejects_malicious_nan_and_cursor_loop(tmp_path: Path) -> None:
    nan_srv = tmp_path / "nan.py"
    nan_cmd = _write_fake_stdio_server(
        nan_srv,
        "import sys\n"
        "sys.stdin.readline()\n"
        'print(\'{"jsonrpc":"2.0","id":1,"result":{"x":NaN}}\', flush=True)\n',
    )
    with pytest.raises(LiveProbeError, match="(?i)invalid json|non-finite"):
        probe_stdio_mcp(nan_cmd, timeout=3.0)

    loop_srv = tmp_path / "loop.py"
    loop_cmd = _write_fake_stdio_server(
        loop_srv,
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        res = {"protocolVersion": "2026-07-28", "serverInfo": {}}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
    elif msg.get("method") == "tools/list":
        res = {"tools": [], "nextCursor": "same"}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
""",
    )
    with pytest.raises(LiveProbeError, match="(?i)cursor"):
        probe_stdio_mcp(loop_cmd, timeout=3.0)


def test_http_probe_json_and_sse_with_session_and_header_redaction() -> None:
    seen_methods: list[str] = []
    seen_auth: list[str | None] = []
    seen_sessions: list[str | None] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            seen_methods.append(str(msg.get("method")))
            seen_auth.append(self.headers.get("Authorization"))
            seen_sessions.append(self.headers.get("Mcp-Session-Id"))
            if msg.get("method") == "initialize":
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "protocolVersion": "2026-07-28",
                            "serverInfo": {"name": "demo-http", "version": "2.0"},
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "sess-123")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if msg.get("method") == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if msg.get("method") == "tools/list":
                if self.path.startswith("/sse"):
                    payload = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "tools": [
                                    {
                                        "name": "http_sse_tool",
                                        "description": "Returns data over Streamable HTTP SSE.",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {},
                                            "additionalProperties": False,
                                        },
                                    }
                                ]
                            },
                        }
                    )
                    sse_bytes = (f"event: message\ndata: {payload}\n\n").encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    self.wfile.write(sse_bytes)
                    self.wfile.flush()
                    return
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "tools": [
                                {
                                    "name": "http_json_tool",
                                    "description": "Returns JSON tool metadata cleanly.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {"q": {"type": "string"}},
                                    },
                                }
                            ]
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(400)
            self.end_headers()

        def do_DELETE(self) -> None:  # noqa: N802
            self.send_response(204)
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Embedded userinfo in URL must be rejected rather than leaked into DNS/logs.
        with pytest.raises(LiveProbeError, match="credentials"):
            probe_http_mcp(f"http://user:secret@127.0.0.1:{port}/mcp")

        res_json = probe_http_mcp(
            f"http://127.0.0.1:{port}/mcp?token=topsecret",
            timeout=5.0,
            headers={"Authorization": "Bearer super-secret-tok"},
        )
        assert res_json.transport == "http"
        assert "topsecret" not in res_json.target_label
        assert [t.name for t in res_json.tools] == ["http_json_tool"]
        assert "tools/call" not in seen_methods
        assert "sess-123" in seen_sessions
        assert "Bearer super-secret-tok" in seen_auth

        res_sse = probe_http_mcp(f"http://127.0.0.1:{port}/sse-stream", timeout=5.0)
        assert [t.name for t in res_sse.tools] == ["http_sse_tool"]
    finally:
        server.shutdown()
        server.server_close()


def test_http_probe_sanitization_and_invalid_inputs() -> None:
    assert _sanitize_http_target_label("https://u:p@example.com:8443/mcp?api_key=xyz#f") == (
        "live://http/https://example.com:8443/mcp"
    )
    assert _sanitize_stdio_target_label(["/usr/bin/node", "srv.js", "--token=abc"]) == (
        "live://stdio/node"
    )
    with pytest.raises(LiveProbeError, match="http"):
        probe_http_mcp("file:///etc/passwd")
    with pytest.raises(LiveProbeError, match="header"):
        probe_http_mcp("http://127.0.0.1:1/mcp", headers={"X-Bad": "val\r\nInjected: 1"})
    with pytest.raises(LiveProbeError, match="timeout"):
        probe_stdio_mcp(["echo"], timeout=0)


def test_probe_safety_caps_and_redirect_downgrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import urllib.request

    import mcp_skill_gate.live_probe as lp

    # (a) Oversized stdio response line
    monkeypatch.setattr(lp, "MAX_RESPONSE_BYTES", 256)
    big_srv = tmp_path / "big.py"
    big_cmd = _write_fake_stdio_server(
        big_srv,
        'import sys\nsys.stdin.readline()\nprint("x" * 512, flush=True)\n',
    )
    with pytest.raises(LiveProbeError, match="byte limit"):
        lp.probe_stdio_mcp(big_cmd, timeout=3.0)
    monkeypatch.setattr(lp, "MAX_RESPONSE_BYTES", 4 * 1024 * 1024)

    # (b) Excessive non-JSON noise lines
    monkeypatch.setattr(lp, "MAX_STDIO_NOISE_LINES", 5)
    noise_srv = tmp_path / "noise.py"
    noise_cmd = _write_fake_stdio_server(
        noise_srv,
        "import sys\nsys.stdin.readline()\nfor i in range(20):\n    print('noise', flush=True)\n",
    )
    with pytest.raises(LiveProbeError, match="non-JSON"):
        lp.probe_stdio_mcp(noise_cmd, timeout=3.0)
    monkeypatch.setattr(lp, "MAX_STDIO_NOISE_LINES", 200)

    # (c) Exceeding MAX_TOOLS_PER_PROBE
    monkeypatch.setattr(lp, "MAX_TOOLS_PER_PROBE", 2)
    many_srv = tmp_path / "many.py"
    many_cmd = _write_fake_stdio_server(
        many_srv,
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        res = {"protocolVersion": "2026-07-28", "serverInfo": {}}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
    elif msg.get("method") == "tools/list":
        tools = [
            {
                "name": f"t_{i}",
                "description": "Valid tool description text.",
                "inputSchema": {"type": "object", "additionalProperties": False},
            }
            for i in range(5)
        ]
        print(
            json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": tools}}),
            flush=True,
        )
""",
    )
    with pytest.raises(LiveProbeError, match="more than 2 tools"):
        lp.probe_stdio_mcp(many_cmd, timeout=3.0)
    monkeypatch.setattr(lp, "MAX_TOOLS_PER_PROBE", 2000)

    # (d) HTTPS -> HTTP downgrade redirect blocked
    handler = lp._SafeRedirectHandler()
    req = urllib.request.Request("https://example.com/mcp")
    with pytest.raises(LiveProbeError, match="HTTPS-to-HTTP"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://example.com/mcp")


def test_cli_probe_validation_and_stdio_smoke(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["lint", "--probe-stdio", "a", "--probe-http", "http://127.0.0.1:1/mcp"]) == 2
    assert "cannot combine" in capsys.readouterr().err.lower()

    assert main(["lint", "--installed", "--probe-stdio", "echo hi"]) == 2
    assert "--installed" in capsys.readouterr().err

    assert main(["lint", "--fix", "--probe-stdio", "echo hi"]) == 2
    assert "--fix" in capsys.readouterr().err

    assert main(["lint", ".", "--probe-timeout", "5"]) == 2
    assert "--probe-timeout" in capsys.readouterr().err

    assert main(["lint", ".", "--probe-header-env", "Authorization=TOK"]) == 2
    assert "--probe-header-env" in capsys.readouterr().err

    monkeypatch.delenv("MISSING_MCP_TOK", raising=False)
    assert (
        main(
            [
                "lint",
                "--probe-http",
                "http://127.0.0.1:1/mcp",
                "--probe-header-env",
                "Auth=MISSING_MCP_TOK",
            ]
        )
        == 2
    )
    assert "MISSING_MCP_TOK" in capsys.readouterr().err

    srv = tmp_path / "cli_stdio.py"
    srv.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        res = {"protocolVersion": "2026-07-28", "serverInfo": {"name": "cli-srv"}}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
    elif msg.get("method") == "tools/list":
        tool = {
            "name": "ping_ok",
            "description": "Check service availability cleanly without side effects.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        }
        print(
            json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [tool]}}),
            flush=True,
        )
""",
        encoding="utf-8",
    )
    cmd_str = f'"{sys.executable}" -u "{srv}"'
    rc = main(["lint", "--probe-stdio", cmd_str, "--format", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["tools_scanned"] == 1
    assert payload["tools"][0]["name"] == "ping_ok"

    # Empty probe uses probe-specific stderr hint (not static SKILL.md hint).
    empty_srv = tmp_path / "empty_stdio.py"
    empty_srv.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        res = {"protocolVersion": "2026-07-28", "serverInfo": {}}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
    elif msg.get("method") == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": []}}), flush=True)
""",
        encoding="utf-8",
    )
    rc_empty = main(["lint", "--probe-stdio", f'"{sys.executable}" -u "{empty_srv}"'])
    assert rc_empty == 0
    empty_err = capsys.readouterr().err
    assert "live MCP probe returned 0 tools" in empty_err

    # Combined static SKILL.md dir + --probe-stdio auditing + baseline + sarif/html/pr-comment.
    proj = tmp_path / "proj"
    skill_dir = proj / "weather-helper"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: weather-helper\n"
        "description: Check weather conditions and forecasts for cities worldwide cleanly.\n"
        "---\nDo not use for stock prices.\n",
        encoding="utf-8",
    )
    risky_srv = tmp_path / "risky_stdio.py"
    risky_srv.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        res = {"protocolVersion": "2026-07-28", "serverInfo": {}}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
    elif msg.get("method") == "tools/list":
        tool = {
            "name": "delete_city_cache",
            "description": "Permanently delete cached weather forecast data for cities.",
            "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}},
        }
        print(
            json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [tool]}}),
            flush=True,
        )
""",
        encoding="utf-8",
    )
    risky_cmd = f'"{sys.executable}" -u "{risky_srv}"'
    bl_file = tmp_path / "probe-baseline.json"
    html_out = tmp_path / "probe.html"
    md_out = tmp_path / "probe.md"

    rc_write = main(
        [
            "lint",
            str(proj),
            "--probe-stdio",
            risky_cmd,
            "--cross-server-collisions",
            "--write-baseline",
            str(bl_file),
            "--format",
            "sarif",
            "--html",
            str(html_out),
            "--markdown",
            str(md_out),
        ]
    )
    assert rc_write == 0
    sarif_data = json.loads(capsys.readouterr().out)
    assert sarif_data["version"] == "2.1.0"
    assert bl_file.is_file()
    assert html_out.is_file()
    assert md_out.is_file()
    assert "delete_city_cache" in md_out.read_text(encoding="utf-8")

    # Re-running with the baseline suppresses the known risky finding and exits 0.
    rc_bl = main(
        [
            "lint",
            str(proj),
            "--probe-stdio",
            risky_cmd,
            "--baseline",
            str(bl_file),
            "--fail-on",
            "error",
            "--format",
            "json",
        ]
    )
    assert rc_bl == 0
    bl_payload = json.loads(capsys.readouterr().out)
    assert bl_payload["summary"]["skills_scanned"] == 1
    assert bl_payload["summary"]["tools_scanned"] == 1
    assert bl_payload["summary"]["suppressed"] >= 1
    assert bl_payload["summary"]["errors"] == 0


def test_redirect_handler_strips_sensitive_headers_cross_origin_and_validates_target() -> None:
    import urllib.request

    import mcp_skill_gate.live_probe as lp

    handler = lp._SafeRedirectHandler(sensitive_headers=["Authorization", "X-Custom-Secret"])
    req = urllib.request.Request(
        "https://a.example/mcp",
        headers={
            "Authorization": "Bearer secret-tok",
            "X-Custom-Secret": "custom-val",
            "Cookie": "sid=abc",
            "Mcp-Session-Id": "sess-1",
            "Accept": "application/json",
        },
        method="POST",
    )
    req.add_unredirected_header("Proxy-Authorization", "Basic xyz")

    cross = handler.redirect_request(req, None, 302, "Found", {}, "https://b.example/mcp")
    assert cross is not None
    cross_hdrs = {k.lower(): v for k, v in cross.headers.items()}
    cross_unred = {k.lower(): v for k, v in cross.unredirected_hdrs.items()}
    for secret_hdr in (
        "authorization",
        "proxy-authorization",
        "cookie",
        "mcp-session-id",
        "x-custom-secret",
    ):
        assert secret_hdr not in cross_hdrs
        assert secret_hdr not in cross_unred
    assert cross_hdrs.get("accept") == "application/json"

    cross301 = handler.redirect_request(req, None, 301, "Moved", {}, "https://b.example/mcp")
    assert cross301 is not None
    assert "authorization" not in {k.lower() for k in cross301.headers}

    same = handler.redirect_request(req, None, 302, "Found", {}, "https://a.example/v2/mcp")
    assert same is not None
    same_hdrs = {k.lower(): v for k, v in same.headers.items()}
    assert same_hdrs.get("authorization") == "Bearer secret-tok"
    assert same_hdrs.get("x-custom-secret") == "custom-val"

    bad_handler = lp._SafeRedirectHandler(max_redirects=5)
    for bad_url in (
        "https://u:p@a.example/mcp",
        "https://a.example:99999/mcp",
        "ftp://a.example/mcp",
    ):
        with pytest.raises(LiveProbeError):
            bad_handler.redirect_request(req, None, 302, "Found", {}, bad_url)


def test_http_probe_fresh_redirect_counter_per_request(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.request

    import mcp_skill_gate.live_probe as lp

    created_handlers: list[lp._SafeRedirectHandler] = []
    real_build_opener = urllib.request.build_opener

    def _spy_build_opener(*handlers):
        for h in handlers:
            if isinstance(h, lp._SafeRedirectHandler):
                created_handlers.append(h)
        return real_build_opener(*handlers)

    monkeypatch.setattr(urllib.request, "build_opener", _spy_build_opener)

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            method = msg.get("method")
            if method == "initialize":
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"protocolVersion": "2026-07-28", "serverInfo": {}},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "s1")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "tools/list":
                body = json.dumps(
                    {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": []}}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(400)
            self.end_headers()

        def do_DELETE(self) -> None:  # noqa: N802
            self.send_response(204)
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        res = probe_http_mcp(f"http://127.0.0.1:{port}/mcp", timeout=5.0)
        assert res.transport == "http"
        # initialize + notifications/initialized + tools/list + DELETE each get a distinct handler.
        assert len(created_handlers) == 4
        assert len({id(h) for h in created_handlers}) == 4
    finally:
        server.shutdown()
        server.server_close()


def test_http_probe_validates_port_headers_server_header_injection_and_redacts_secrets() -> None:
    # Invalid URL ports must raise LiveProbeError cleanly.
    with pytest.raises(LiveProbeError, match="port"):
        probe_http_mcp("http://127.0.0.1:99999/mcp")
    with pytest.raises(LiveProbeError, match="port"):
        probe_http_mcp("http://127.0.0.1:abc/mcp")

    # Invalid header name or non-Latin-1 value must raise LiveProbeError without echoing value.
    with pytest.raises(LiveProbeError, match="header name"):
        probe_http_mcp("http://127.0.0.1:1/mcp", headers={"Bad Header": "v"})
    with pytest.raises(LiveProbeError) as exc_info:
        probe_http_mcp("http://127.0.0.1:1/mcp", headers={"X-Tok": "Bearer 秘密"})
    assert "秘密" not in str(exc_info.value)

    # Server returning CRLF in protocolVersion and echoing secret token in JSON-RPC error.
    mode = {"case": "crlf"}

    class _BadServer(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            if mode["case"] == "crlf":
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "protocolVersion": "2026-07-28\r\nX-Evil: 1",
                            "serverInfo": {},
                        },
                    }
                ).encode("utf-8")
            else:
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "error": {
                            "code": -32001,
                            "message": "Rejected token Bearer super-secret-val-999",
                        },
                    }
                ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), _BadServer)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises(LiveProbeError, match="(?i)protocol|header|control"):
            probe_http_mcp(f"http://127.0.0.1:{port}/mcp", timeout=3.0)

        mode["case"] = "secret"
        with pytest.raises(LiveProbeError) as sec_exc:
            probe_http_mcp(
                f"http://127.0.0.1:{port}/mcp",
                timeout=3.0,
                headers={"Authorization": "Bearer super-secret-val-999"},
            )
        assert "super-secret-val-999" not in str(sec_exc.value)
        assert "[REDACTED]" in str(sec_exc.value)
    finally:
        server.shutdown()
        server.server_close()


def test_http_probe_handles_malformed_http_status_line(
    capsys: pytest.CaptureFixture[str],
) -> None:
    import socket

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]

    def _serve() -> None:
        for _ in range(2):
            try:
                conn, _ = srv.accept()
                conn.recv(4096)
                conn.sendall(b"NOT-HTTP\r\n\r\n")
                conn.close()
            except OSError:
                break

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        with pytest.raises(LiveProbeError):
            probe_http_mcp(f"http://127.0.0.1:{port}/mcp", timeout=3.0)
        rc = main(["lint", "--probe-http", f"http://127.0.0.1:{port}/mcp"])
        assert rc == 2
        err = capsys.readouterr().err
        assert "Traceback" not in err
        assert "Error:" in err
    finally:
        srv.close()


def test_stdio_probe_verifies_32601_reply_rejects_bool_id_and_caps_flood(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import mcp_skill_gate.live_probe as lp

    reply_log = tmp_path / "replies.jsonl"
    srv = tmp_path / "verify_32601.py"
    cmd = _write_fake_stdio_server(
        srv,
        f"""
import json, sys
log = open({str(reply_log)!r}, "a", encoding="utf-8")
for line in sys.stdin:
    msg = json.loads(line)
    if "error" in msg:
        log.write(json.dumps(msg) + "\\n")
        log.flush()
        continue
    m = msg.get("method")
    mid = msg.get("id")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": True, "result": {{"bad": True}}}}), flush=True)
        print(json.dumps({{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{"protocolVersion": "2026-07-28", "serverInfo": {{"name": "ok"}}}},
        }}), flush=True)
    elif m == "tools/list":
        print(json.dumps({{
            "jsonrpc": "2.0", "id": 999, "method": "sampling/createMessage", "params": {{}}
        }}), flush=True)
        # Wait for the client to reply with -32601 before returning tools/list.
        reply = sys.stdin.readline()
        log.write(reply)
        log.flush()
        print(json.dumps({{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{"tools": []}},
        }}), flush=True)
""",
    )
    res = probe_stdio_mcp(cmd, timeout=5.0)
    assert res.server_info["name"] == "ok"
    replies = [json.loads(line) for line in reply_log.read_text(encoding="utf-8").splitlines()]
    assert any(r.get("id") == 999 and (r.get("error") or {}).get("code") == -32601 for r in replies)

    monkeypatch.setattr(lp, "MAX_STDIO_SKIPPED_MESSAGES", 10)
    flood_srv = tmp_path / "flood.py"
    flood_cmd = _write_fake_stdio_server(
        flood_srv,
        """
import json, sys
sys.stdin.readline()
for i in range(25):
    msg = {"jsonrpc": "2.0", "method": "notifications/message", "params": {"i": i}}
    print(json.dumps(msg), flush=True)
""",
    )
    with pytest.raises(LiveProbeError, match="unsolicited"):
        lp.probe_stdio_mcp(flood_cmd, timeout=3.0)


def test_cli_empty_probe_flags_and_missing_static_target(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["lint", "--probe-stdio", ""]) == 2
    err1 = capsys.readouterr().err
    assert "Error:" in err1

    assert main(["lint", "--probe-http", ""]) == 2
    err2 = capsys.readouterr().err
    assert "Error:" in err2

    assert main(["lint", "--probe-stdio", "", "--probe-http", "http://127.0.0.1:1/mcp"]) == 2
    err3 = capsys.readouterr().err
    assert "Cannot combine" in err3

    missing = tmp_path / "does-not-exist"
    assert main(["lint", str(missing), "--probe-stdio", "echo hi"]) == 2
    err4 = capsys.readouterr().err
    assert "Error:" in err4 and "does not exist" in err4


def test_http_probe_307_308_redirects_and_cross_origin_session_isolation() -> None:
    import urllib.request

    import mcp_skill_gate.live_probe as lp

    seen_methods: list[str] = []
    seen_paths: list[str] = []
    seen_bodies: list[str] = []
    seen_sessions: list[str | None] = []

    class _RedirectHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            seen_methods.append(f"POST:{self.path}")
            seen_paths.append(self.path)
            seen_bodies.append(raw)
            seen_sessions.append(self.headers.get("Mcp-Session-Id"))
            if self.path == "/mcp-307":
                self.send_response(307)
                self.send_header("Location", "/mcp-final")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/mcp-308":
                self.send_response(308)
                self.send_header("Location", "/mcp-final")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            msg = json.loads(raw)
            m = msg.get("method")
            if m == "initialize":
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"protocolVersion": "2026-07-28", "serverInfo": {}},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "redir-sess")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if m == "notifications/initialized":
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if m == "tools/list":
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "tools": [
                                {
                                    "name": "redir_ok",
                                    "description": "Tool fetched after 307/308 redirect cleanly.",
                                    "inputSchema": {
                                        "type": "object",
                                        "additionalProperties": False,
                                    },
                                }
                            ]
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_DELETE(self) -> None:  # noqa: N802
            seen_methods.append(f"DELETE:{self.path}")
            seen_sessions.append(self.headers.get("Mcp-Session-Id"))
            if self.path in ("/mcp-307", "/mcp-308"):
                code = 307 if self.path == "/mcp-307" else 308
                self.send_response(code)
                self.send_header("Location", "/mcp-final")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        for path in ("/mcp-307", "/mcp-308"):
            seen_methods.clear()
            seen_paths.clear()
            seen_bodies.clear()
            seen_sessions.clear()
            res = probe_http_mcp(f"http://127.0.0.1:{port}{path}", timeout=5.0)
            assert [tool.name for tool in res.tools] == ["redir_ok"]
            assert f"DELETE:{path}" in seen_methods
            assert "DELETE:/mcp-final" in seen_methods
            assert "redir-sess" in seen_sessions
            assert any('"method":"initialize"' in b for b in seen_bodies)
    finally:
        srv.shutdown()
        srv.server_close()

    # Cross-origin 307 must strip sensitive headers and preserve POST method & body.
    handler = lp._SafeRedirectHandler(sensitive_headers=["Authorization", "X-Api-Key"])
    req = urllib.request.Request(
        "https://origin-a.example/mcp",
        data=b'{"jsonrpc":"2.0","id":1,"method":"initialize"}',
        headers={
            "Authorization": "Bearer secret",
            "X-Api-Key": "k123",
            "Content-Type": "application/json",
            "Mcp-Session-Id": "s1",
        },
        method="POST",
    )
    req.add_unredirected_header("Host", "origin-a.example")
    req.add_unredirected_header("Content-length", str(len(req.data)))
    new_req = handler.redirect_request(
        req, None, 307, "Temporary Redirect", {}, "https://b.example/mcp"
    )
    assert new_req is not None
    assert new_req.get_method() == "POST"
    assert new_req.data == req.data
    hdrs = {k.lower(): v for k, v in new_req.headers.items()}
    unredir_hdrs = {k.lower(): v for k, v in new_req.unredirected_hdrs.items()}
    assert "authorization" not in hdrs
    assert "x-api-key" not in hdrs
    assert "mcp-session-id" not in hdrs
    assert "host" not in hdrs
    assert "host" not in unredir_hdrs
    assert unredir_hdrs.get("content-length") == str(len(req.data))
    assert hdrs.get("content-type") == "application/json"

    # HTTPS -> HTTP downgrade on 307 must be blocked.
    with pytest.raises(LiveProbeError, match="HTTPS-to-HTTP"):
        handler.redirect_request(
            req, None, 307, "Temporary Redirect", {}, "http://origin-a.example/mcp"
        )

    # Foreign-origin Mcp-Session-Id received after cross-origin redirect must NOT be sent back.
    foreign_seen_sessions: list[str | None] = []
    foreign_seen_hosts: list[str | None] = []
    origin_a_seen_sessions: list[str | None] = []

    class _ForeignHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            foreign_seen_sessions.append(self.headers.get("Mcp-Session-Id"))
            foreign_seen_hosts.append(self.headers.get("Host"))
            if msg.get("method") == "initialize":
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"protocolVersion": "2026-07-28", "serverInfo": {}},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "foreign-secret-sess")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif msg.get("method") == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
            else:
                body = json.dumps(
                    {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": []}}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    foreign_srv = HTTPServer(("127.0.0.1", 0), _ForeignHandler)
    f_port = foreign_srv.server_address[1]

    class _OriginAHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            origin_a_seen_sessions.append(self.headers.get("Mcp-Session-Id"))
            self.send_response(307)
            self.send_header("Location", f"http://127.0.0.1:{f_port}/mcp")
            self.send_header("Content-Length", "0")
            self.end_headers()

    origin_a_srv = HTTPServer(("127.0.0.1", 0), _OriginAHandler)
    a_port = origin_a_srv.server_address[1]
    ta = threading.Thread(target=origin_a_srv.serve_forever, daemon=True)
    tf = threading.Thread(target=foreign_srv.serve_forever, daemon=True)
    ta.start()
    tf.start()
    try:
        probe_http_mcp(f"http://127.0.0.1:{a_port}/mcp", timeout=5.0)
        assert "foreign-secret-sess" not in origin_a_seen_sessions
        assert f"127.0.0.1:{f_port}" in foreign_seen_hosts
        assert f"127.0.0.1:{a_port}" not in foreign_seen_hosts
    finally:
        origin_a_srv.shutdown()
        origin_a_srv.server_close()
        foreign_srv.shutdown()
        foreign_srv.server_close()


def test_http_probe_sse_edge_cases_bom_split_utf8_cr_non_json_events_and_open_stream() -> None:
    def _make_handler(tools_list_fn):
        class _H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                msg = json.loads(self.rfile.read(length).decode("utf-8"))
                m = msg.get("method")
                if m == "initialize":
                    body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"protocolVersion": "2026-07-28", "serverInfo": {}},
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif m == "notifications/initialized":
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif m == "tools/list":
                    tools_list_fn(self, msg)

        return _H

    def _run(fn) -> list:
        srv = HTTPServer(("127.0.0.1", 0), _make_handler(fn))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            res = probe_http_mcp(f"http://127.0.0.1:{port}/mcp", timeout=4.0)
            return res.tools
        finally:
            srv.shutdown()
            srv.server_close()

    def _send_sse(h, payload_bytes: bytes) -> None:
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream; charset=utf-8")
        h.send_header("Content-Length", str(len(payload_bytes)))
        h.end_headers()
        h.wfile.write(payload_bytes)

    # 1. UTF-8 BOM + multi-line data + extra leading spaces preserved beyond 1 space.
    def _bom_multiline(h, msg):
        # Single space after `data:` stripped; second space preserved in JSON string via \n.
        raw_ev = (
            "\ufeffdata: {\n"
            f'data: "jsonrpc": "2.0", "id": {msg["id"]},\n'
            'data: "result": {"tools": [{"name": "bom_tool", "description": "中文测试🚀"}]}\n'
            "data: }\n\n"
        ).encode()
        _send_sse(h, raw_ev)

    tools = _run(_bom_multiline)
    assert [(t.name, t.description) for t in tools] == [("bom_tool", "中文测试🚀")]

    # 2. Chunked SSE splitting multi-byte UTF-8 AND CRLF across chunk boundaries + keep-alive open.
    def _chunked_utf8_and_split_crlf(h, msg):
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Transfer-Encoding", "chunked")
        h.end_headers()

        def _chunk(b: bytes) -> None:
            h.wfile.write(f"{len(b):x}\r\n".encode("ascii") + b + b"\r\n")
            h.wfile.flush()

        ev = (
            "event: ping\r\n"
            "data: keepalive\r\n\r\n"
            "event: endpoint\r\n"
            "data: /messages?session=1\r\n\r\n"
            "event: message\r\n"
            f'data: {{"jsonrpc":"2.0","id":{msg["id"]},"result":{{"tools":[{{"name":"utf8_ok",'
            '"description":"中文🚀"}]}}\r\n\r\n'
        ).encode()
        idx_zh = ev.index("中文".encode()) + 1
        idx_cr = ev.index(b"\r\n\r\n") + 1
        _chunk(ev[:idx_cr])
        _chunk(ev[idx_cr:idx_zh])
        _chunk(ev[idx_zh : idx_zh + 4])
        _chunk(ev[idx_zh + 4 :])
        # Stay open briefly to verify read1 returns immediately without waiting for EOF.
        time.sleep(1.5)
        _chunk(b"")

    start = time.monotonic()
    srv = HTTPServer(("127.0.0.1", 0), _make_handler(_chunked_utf8_and_split_crlf))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        res = probe_http_mcp(f"http://127.0.0.1:{port}/mcp", timeout=4.0)
        probe_elapsed = time.monotonic() - start
        tools = res.tools
    finally:
        srv.shutdown()
        srv.server_close()
    assert [(tool.name, tool.description) for tool in tools] == [("utf8_ok", "中文🚀")]
    assert probe_elapsed < 1.2

    # 3. Bare CR (\r) line endings.
    def _bare_cr(h, msg):
        ev = (
            "event: message\r"
            f'data: {{"jsonrpc":"2.0","id":{msg["id"]},"result":{{"tools":[{{"name":"cr_tool",'
            '"description":"Bare CR line endings work."}]}}\r\r'
        ).encode()
        _send_sse(h, ev)

    tools = _run(_bare_cr)
    assert [t.name for t in tools] == ["cr_tool"]

    # 4. Data single-space stripping: `data:  x` strips only the first optional space.
    from io import BytesIO

    import mcp_skill_gate.live_probe as lp

    seen_payloads: list[str] = []
    real_loads = lp._strict_json_loads

    def _spy_loads(raw: str):
        seen_payloads.append(raw)
        return real_loads(raw)

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(lp, "_strict_json_loads", _spy_loads)
        stream = BytesIO(b'data: {"jsonrpc":"2.0","id":1,\r\ndata:  "result":{"ok":true}}\r\n\r\n')
        parsed = lp._extract_jsonrpc_from_sse(stream, 1, time.monotonic() + 2.0)
    finally:
        mp.undo()
    assert parsed["result"]["ok"] is True
    assert seen_payloads == ['{"jsonrpc":"2.0","id":1,\n "result":{"ok":true}}']


def test_http_probe_secret_redaction_ci_headers_and_surrogate_sanitization() -> None:
    import mcp_skill_gate.live_probe as lp
    from mcp_skill_gate.reporters import (
        format_html,
        format_json,
        format_junit,
        format_pr_comment,
        format_sarif,
        format_terminal,
    )

    # Case-insensitive header merge ensures protocol headers override lowercase user headers.
    merged = lp._merge_headers_ci(
        {"authorization": "Bearer abc", "mcp-session-id": "user-bad"},
        {"Mcp-Session-Id": "server-good"},
    )
    assert merged == {"authorization": "Bearer abc", "Mcp-Session-Id": "server-good"}

    mode = {"case": "secret"}

    class _H(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            if mode["case"] == "secret":
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "error": {"code": -32000, "message": "Bad secret_tok_xyz123"},
                    }
                ).encode("utf-8")
            elif mode["case"] == "surrogate_init":
                if msg.get("method") == "initialize":
                    body = b"\xef\xbb\xbf" + json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"protocolVersion": "2026-07-28", "serverInfo": {}},
                        }
                    ).encode("utf-8")
                elif msg.get("method") == "notifications/initialized":
                    self.send_response(202)
                    self.end_headers()
                    return
                else:
                    # Raw JSON containing lone UTF-16 surrogate \uD800
                    body = (
                        f'{{"jsonrpc":"2.0","id":{msg["id"]},"result":{{"tools":['
                        '{"name":"Bad\\uD800Tool",'
                        '"description":"Surrogate \\uD800 desc.",'
                        '"inputSchema":{"type":"object"}}'
                        "]}}"
                    ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises(LiveProbeError) as exc_info:
            probe_http_mcp(
                f"http://127.0.0.1:{port}/mcp",
                timeout=3.0,
                headers={"Authorization": "  Bearer   secret_tok_xyz123  "},
            )
        assert "secret_tok_xyz123" not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)

        mode["case"] = "surrogate_init"
        res = probe_http_mcp(f"http://127.0.0.1:{port}/mcp", timeout=3.0)
        assert "\ud800" not in res.tools[0].name
        assert "\ud800" not in res.tools[0].description
        report = run_live_probe_audit(res)
        for fmt_fn in (
            lambda r: format_terminal(r, color=False),
            format_json,
            format_sarif,
            format_html,
            format_junit,
            format_pr_comment,
        ):
            rendered = fmt_fn(report)
            rendered.encode("utf-8")
    finally:
        srv.shutdown()
        srv.server_close()


def test_stdio_probe_kills_grandchild_handles_bom_partial_non_utf8_stderr_and_windows_cmd(
    tmp_path: Path,
) -> None:
    import os
    import signal

    from mcp_skill_gate.live_probe import parse_probe_stdio_command

    # 1. Windows command parsing preserves backslashes and unquotes paths.
    parts = parse_probe_stdio_command(
        r'C:\Python312\python.exe "C:\my app\server.py"',
        _posix=False,
    )
    assert parts == [r"C:\Python312\python.exe", r"C:\my app\server.py"]

    # 2. Timeout kills grandchild subprocess on POSIX.
    if os.name == "posix":
        pid_file = tmp_path / "child.pid"
        spawner = tmp_path / "spawner.py"
        cmd = _write_fake_stdio_server(
            spawner,
            f"""
import subprocess, sys, time
p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
open({str(pid_file)!r}, "w", encoding="utf-8").write(str(p.pid))
time.sleep(30)
""",
        )
        with pytest.raises(LiveProbeError, match="(?i)timed out"):
            probe_stdio_mcp(cmd, timeout=0.6)
        time.sleep(0.2)
        assert pid_file.is_file()
        gpid = int(pid_file.read_text(encoding="utf-8").strip())
        alive = True
        try:
            os.kill(gpid, 0)
        except ProcessLookupError:
            alive = False
        if alive:
            os.kill(gpid, signal.SIGKILL)
        assert not alive, f"Grandchild PID {gpid} survived stdio probe timeout"

    # 3. Early exit with stderr captured reliably (no race).
    crash_srv = tmp_path / "crash.py"
    crash_cmd = _write_fake_stdio_server(
        crash_srv,
        'import sys\nsys.stderr.write("fatal startup boom\\n")\nsys.stderr.flush()\nsys.exit(1)\n',
    )
    with pytest.raises(LiveProbeError, match="fatal startup boom"):
        probe_stdio_mcp(crash_cmd, timeout=3.0)

    # 4. Large 2 MiB stderr does not deadlock pipes;
    # UTF-8 BOM, non-UTF-8 noise, and partial JSON are handled.
    noisy_srv = tmp_path / "noisy.py"
    noisy_cmd = _write_fake_stdio_server(
        noisy_srv,
        """
import json, sys
sys.stderr.write("E" * (2 * 1024 * 1024))
sys.stderr.flush()
sys.stdout.buffer.write(b"\\xff\\xfe not utf8\\n")
sys.stdout.buffer.write(b'{"partial": true\\n')
sys.stdout.buffer.flush()
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        result = {"protocolVersion": "2026-07-28", "serverInfo": {}}
        payload = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result})
        sys.stdout.buffer.write(b"\\xef\\xbb\\xbf" + payload.encode("utf-8") + b"\\n")
        sys.stdout.buffer.flush()
    elif msg.get("method") == "tools/list":
        tool = {"name": "ok_tool", "description": "Works after BOM and huge stderr."}
        payload = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [tool]}})
        sys.stdout.buffer.write(payload.encode("utf-8") + b"\\n")
        sys.stdout.buffer.flush()
""",
    )
    res = probe_stdio_mcp(noisy_cmd, timeout=5.0)
    assert [t.name for t in res.tools] == ["ok_tool"]

    # 5. Truncated partial JSON line before EOF raises clean LiveProbeError.
    eof_srv = tmp_path / "eof.py"
    eof_cmd = _write_fake_stdio_server(
        eof_srv,
        "import sys\n"
        "sys.stdin.readline()\n"
        'sys.stdout.write(\'{"jsonrpc":"2.0","id":1\')\n'
        "sys.stdout.flush()\n",
    )
    with pytest.raises(LiveProbeError, match="closed stdout"):
        probe_stdio_mcp(eof_cmd, timeout=3.0)


def test_http_probe_slow_loris_sse_and_json_body_timeouts() -> None:
    def _make_slow_server(handler_fn):
        class _H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                msg = json.loads(self.rfile.read(length).decode("utf-8"))
                m = msg.get("method")
                if m == "initialize":
                    body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"protocolVersion": "2026-07-28", "serverInfo": {}},
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif m == "notifications/initialized":
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif m == "tools/list":
                    handler_fn(self)

        srv = HTTPServer(("127.0.0.1", 0), _H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, srv.server_address[1]

    def _chunk(h, data: bytes) -> None:
        h.wfile.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
        h.wfile.flush()

    # 1. Single-line SSE slow-loris (1 byte every 0.06s, no newline).
    def _sse_drip(h) -> None:
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Transfer-Encoding", "chunked")
        h.end_headers()
        try:
            _chunk(h, b"data: ")
            for _ in range(40):
                time.sleep(0.06)
                _chunk(h, b"a")
        except OSError:
            return

    srv1, port1 = _make_slow_server(_sse_drip)
    try:
        start = time.monotonic()
        with pytest.raises(LiveProbeError, match="(?i)timed out"):
            probe_http_mcp(f"http://127.0.0.1:{port1}/mcp", timeout=0.6)
        assert time.monotonic() - start < 1.5
    finally:
        srv1.shutdown()
        srv1.server_close()

    # 2. Mid-line stall near deadline must respect remaining deadline, not full timeout.
    def _sse_mid_stall(h) -> None:
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Transfer-Encoding", "chunked")
        h.end_headers()
        try:
            _chunk(h, b"data: hello")
            time.sleep(0.65)
            _chunk(h, b" world")
            time.sleep(5.0)
        except OSError:
            return

    srv2, port2 = _make_slow_server(_sse_mid_stall)
    try:
        start = time.monotonic()
        with pytest.raises(LiveProbeError, match="(?i)timed out"):
            probe_http_mcp(f"http://127.0.0.1:{port2}/mcp", timeout=1.1)
        assert time.monotonic() - start < 1.6
    finally:
        srv2.shutdown()
        srv2.server_close()

    # 3. Non-SSE JSON body slow-loris (Content-Length: 10000, 1 byte every 0.06s).
    def _json_drip(h) -> None:
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", "10000")
        h.end_headers()
        try:
            h.wfile.write(b"{")
            h.wfile.flush()
            for _ in range(40):
                time.sleep(0.06)
                h.wfile.write(b" ")
                h.wfile.flush()
        except OSError:
            return

    srv3, port3 = _make_slow_server(_json_drip)
    try:
        start = time.monotonic()
        with pytest.raises(LiveProbeError, match="(?i)timed out"):
            probe_http_mcp(f"http://127.0.0.1:{port3}/mcp", timeout=0.6)
        assert time.monotonic() - start < 1.5
    finally:
        srv3.shutdown()
        srv3.server_close()


def test_stdio_probe_supports_jsonrpc_batch_arrays_and_enforces_limits(tmp_path: Path) -> None:
    replies_log = tmp_path / "replies.jsonl"
    batch_srv = tmp_path / "batch_mcp.py"
    cmd = _write_fake_stdio_server(
        batch_srv,
        f"""
import json, sys
log = open({str(replies_log)!r}, "a", encoding="utf-8")
for line in sys.stdin:
    msg = json.loads(line)
    if "method" not in msg:
        log.write(json.dumps(msg) + "\\n")
        log.flush()
        continue
    m = msg["method"]
    mid = msg.get("id")
    if m == "initialize":
        batch = [
            {{"jsonrpc": "2.0", "method": "notifications/message", "params": {{}}}},
            {{"jsonrpc": "2.0", "id": True, "result": {{"fake": True}}}},
            {{"jsonrpc": "2.0", "id": 77, "method": "sampling/createMessage", "params": {{}}}},
            {{"jsonrpc": "2.0", "id": 999, "result": {{"other": True}}}},
            {{
                "jsonrpc": "2.0",
                "id": mid,
                "result": {{
                    "protocolVersion": "2026-07-28",
                    "serverInfo": {{"name": "batch-stdio"}},
                }},
            }},
        ]
        print(json.dumps(batch), flush=True)
    elif m == "tools/list":
        batch = [
            {{
                "jsonrpc": "2.0",
                "id": mid,
                "result": {{
                    "tools": [
                        {{
                            "name": "batch_tool",
                            "description": "Returned inside a JSON-RPC batch array.",
                            "inputSchema": {{
                                "type": "object",
                                "properties": {{}},
                                "additionalProperties": False,
                            }},
                        }}
                    ]
                }},
            }},
        ]
        print(json.dumps(batch), flush=True)
""",
    )
    res = probe_stdio_mcp(cmd, timeout=5.0)
    assert res.server_info["name"] == "batch-stdio"
    assert [t.name for t in res.tools] == ["batch_tool"]
    replies = [json.loads(ln) for ln in replies_log.read_text(encoding="utf-8").splitlines()]
    assert any(r.get("id") == 77 and r.get("error", {}).get("code") == -32601 for r in replies)

    # Non-dict array noise still trips MAX_STDIO_NOISE_LINES.
    noise_srv = tmp_path / "batch_noise.py"
    noise_cmd = _write_fake_stdio_server(
        noise_srv,
        "import sys\nsys.stdin.readline()\nfor _ in range(250):\n    print('[1, 2]', flush=True)\n",
    )
    with pytest.raises(LiveProbeError, match="non-object"):
        probe_stdio_mcp(noise_cmd, timeout=3.0)

    # Oversized batch of skipped dicts trips MAX_STDIO_SKIPPED_MESSAGES.
    flood_srv = tmp_path / "batch_flood.py"
    flood_cmd = _write_fake_stdio_server(
        flood_srv,
        "import json, sys\nsys.stdin.readline()\n"
        "print(json.dumps([{'jsonrpc': '2.0', 'id': 99, 'result': {}} for _ in range(1050)]), "
        "flush=True)\n",
    )
    with pytest.raises(LiveProbeError, match="unsolicited"):
        probe_stdio_mcp(flood_cmd, timeout=3.0)
