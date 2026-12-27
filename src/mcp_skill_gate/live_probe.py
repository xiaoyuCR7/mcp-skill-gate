"""Explicit opt-in, read-only live MCP probe adapter (stdio & Streamable HTTP)."""

from __future__ import annotations

import codecs
import http.client
import json
import math
import os
import queue
import re
import shlex
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_skill_gate._version import __version__
from mcp_skill_gate.models import Finding, Severity, ToolSpec
from mcp_skill_gate.scanners.base import ANNOTATION_HINT_ALIASES

DEFAULT_PROBE_TIMEOUT = 15.0
MAX_PROBE_TIMEOUT = 300.0
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_TOOLS_PER_PROBE = 2000
MAX_LIST_PAGES = 20
MAX_STDIO_NOISE_LINES = 200
MAX_STDIO_SKIPPED_MESSAGES = 1000
MAX_STDERR_BYTES = 64 * 1024  # 64 KiB
MAX_HTTP_REDIRECTS = 3

_DEFAULT_PROTOCOL_VERSION = "2026-07-28"
_ALLOWED_PROBE_METHODS = frozenset(
    {
        "initialize",
        "notifications/initialized",
        "tools/list",
    }
)


class LiveProbeError(RuntimeError):
    """Raised when a read-only live MCP probe fails validation, transport, or safety checks."""


@dataclass(slots=True)
class ProbeResult:
    """Catalog and findings collected from a read-only live MCP server probe."""

    target_label: str
    transport: str
    tools: list[ToolSpec] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    server_info: dict[str, Any] = field(default_factory=dict)
    protocol_version: str | None = None


def _matches_req_id(candidate_id: Any, req_id: int) -> bool:
    return not isinstance(candidate_id, bool) and candidate_id == req_id


def _origin_tuple(parsed: urllib.parse.SplitResult) -> tuple[str, str, int]:
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _sanitize_surrogates(value: Any) -> Any:
    if isinstance(value, str):
        return _SURROGATE_RE.sub("\ufffd", value)
    if isinstance(value, list):
        return [_sanitize_surrogates(item) for item in value]
    if isinstance(value, dict):
        return {_sanitize_surrogates(k): _sanitize_surrogates(v) for k, v in value.items()}
    return value


def _merge_headers_ci(base: dict[str, str], *overrides: dict[str, str]) -> dict[str, str]:
    merged: dict[str, str] = {}
    key_map: dict[str, str] = {}
    for mapping in (base, *overrides):
        for k, v in mapping.items():
            lk = k.lower()
            prev = key_map.get(lk)
            if prev is not None and prev != k:
                merged.pop(prev, None)
            merged[k] = v
            key_map[lk] = k
    return merged


def _redact_secrets(text: str, secrets: Iterable[str]) -> str:
    tokens: set[str] = set()
    for raw in secrets:
        if not raw:
            continue
        tokens.add(raw)
        stripped = raw.strip()
        if stripped:
            tokens.add(stripped)
            lower = stripped.lower()
            for prefix in ("bearer ", "basic ", "token ", "apikey ", "api-key "):
                if lower.startswith(prefix):
                    suffix = stripped[len(prefix) :].strip()
                    if len(suffix) >= 4:
                        tokens.add(suffix)
            parts = stripped.split()
            if len(parts) == 2 and len(parts[1]) >= 6:
                tokens.add(parts[1])
    if not tokens:
        return text
    out = text
    for tok in sorted(tokens, key=lambda t: (-len(t), t)):
        out = out.replace(tok, "[REDACTED]")
    return out


def _validate_header_value_safe(val: str, name: str) -> str:
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
        raise LiveProbeError(f"Invalid control character in HTTP header '{name}'.")
    try:
        val.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise LiveProbeError(f"HTTP header '{name}' contains non-Latin-1 characters.") from exc
    return val


def _reject_non_finite_constant(token: str) -> Any:
    raise LiveProbeError(f"Server returned non-finite JSON constant: {token}.")


def _strict_json_loads(raw: str) -> Any:
    try:
        parsed = json.loads(raw, parse_constant=_reject_non_finite_constant)
    except json.JSONDecodeError as exc:
        raise LiveProbeError(f"Invalid JSON from MCP server: {exc.msg}.") from exc
    if "\\u" in raw or any(0xD800 <= ord(c) <= 0xDFFF for c in raw):
        return _sanitize_surrogates(parsed)
    return parsed


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise LiveProbeError(f"Invalid probe timeout: {timeout!r}.")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_PROBE_TIMEOUT:
        raise LiveProbeError(
            f"Probe timeout must be a finite number in (0, {MAX_PROBE_TIMEOUT}], got {timeout}."
        )
    return val


def _assert_method_allowed(method: str) -> None:
    if method not in _ALLOWED_PROBE_METHODS:
        raise LiveProbeError(f"Blocked non-read-only MCP method in probe: {method}.")


def _validate_header_map(headers: dict[str, str] | None) -> dict[str, str]:
    clean: dict[str, str] = {}
    if not headers:
        return clean
    for key, val in headers.items():
        if not isinstance(key, str) or not isinstance(val, str):
            raise LiveProbeError("HTTP header keys and values must be strings.")
        k = key.strip()
        if not k or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F or ch == ":" for ch in k):
            raise LiveProbeError("Invalid HTTP header name.")
        clean = _merge_headers_ci(clean, {k: _validate_header_value_safe(val, k)})
    return clean


def _validate_http_url(url: str) -> urllib.parse.SplitResult:
    if not isinstance(url, str) or not url.strip():
        raise LiveProbeError("MCP HTTP URL must be a non-empty string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise LiveProbeError("MCP HTTP URL contains invalid control characters.")
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        raise LiveProbeError(
            f"Unsupported URL scheme '{parsed.scheme}'; only http:// and https:// are allowed."
        )
    if not parsed.hostname:
        raise LiveProbeError("MCP HTTP URL must include a valid hostname.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise LiveProbeError("MCP HTTP URL contains an invalid port.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise LiveProbeError("MCP HTTP URL port must be in range 1-65535.")
    if parsed.username is not None or parsed.password is not None:
        raise LiveProbeError(
            "Do not embed credentials in the MCP HTTP URL; use --probe-header-env instead."
        )
    return parsed


def _sanitize_http_target_label(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower() or "http"
    host = parsed.hostname or "unknown"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    path = parsed.path or "/"
    return f"live://http/{scheme}://{netloc}{path}"


def _sanitize_stdio_target_label(command: Sequence[str], label: str | None = None) -> str:
    if label and label.strip():
        safe = label.strip().replace("\\", "/").rsplit("/", 1)[-1]
        return f"live://stdio/{safe}"
    exe = Path(command[0]).name if command else "unknown"
    return f"live://stdio/{exe or 'unknown'}"


def _build_initialize_params() -> dict[str, Any]:
    return {
        "protocolVersion": _DEFAULT_PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {
            "name": "mcp-skill-gate",
            "version": __version__,
        },
    }


def _extract_annotations(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in raw.items():
        alias = ANNOTATION_HINT_ALIASES.get(str(k))
        if alias and isinstance(v, bool):
            out[alias] = v
    return out


def _parse_probe_tools(
    raw_tools: Any,
    *,
    target_label: str,
    source: str,
) -> tuple[list[ToolSpec], list[Finding]]:
    if not isinstance(raw_tools, list):
        raise LiveProbeError("Server `tools/list` response `tools` field must be a list.")
    tools: list[ToolSpec] = []
    findings: list[Finding] = []
    for item in raw_tools:
        if not isinstance(item, dict):
            raise LiveProbeError("Server `tools/list` entry must be a JSON object.")
        name = item.get("name")
        title = item.get("title")
        desc = item.get("description")
        schema = item.get("inputSchema", item.get("input_schema"))
        has_output_schema = "outputSchema" in item or "output_schema" in item
        output_schema = item.get("outputSchema", item.get("output_schema"))
        annotations = _extract_annotations(item.get("annotations"))

        if has_output_schema and output_schema is None:
            findings.append(
                Finding(
                    rule_id="MCP_INVALID_OUTPUT_SCHEMA",
                    severity=Severity.ERROR,
                    category="mcp",
                    message=(
                        f"Tool `{name}` declares `outputSchema: null` "
                        "(omit it when unused per MCP 2026-07-28)."
                    ),
                    path=target_label,
                    target=name.strip() if isinstance(name, str) else None,
                )
            )

        tools.append(
            ToolSpec(
                name=name.strip() if isinstance(name, str) else "",
                description=desc.strip() if isinstance(desc, str) else "",
                input_schema=schema if isinstance(schema, dict) else None,
                path=target_label,
                source=source,
                annotations=annotations,
                title=title.strip() if isinstance(title, str) else None,
                output_schema=output_schema if has_output_schema else None,
                scope=target_label,
            )
        )
    return tools, findings


def _remaining_time(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        raise LiveProbeError("Live MCP probe timed out.")
    return remaining


def _validate_jsonrpc_result(msg: dict[str, Any], method: str) -> dict[str, Any]:
    if "error" in msg:
        err = msg["error"]
        if isinstance(err, dict):
            code = err.get("code")
            detail = str(err.get("message") or "unknown error")[:240]
            raise LiveProbeError(
                f"MCP server returned JSON-RPC error for {method} ({code}): {detail}"
            )
        raise LiveProbeError(f"MCP server returned JSON-RPC error for {method}.")
    result = msg.get("result")
    if not isinstance(result, dict):
        raise LiveProbeError(f"MCP server returned invalid result object for {method}.")
    return result


def _terminate_process(proc: subprocess.Popen[bytes]) -> None:
    try:
        if proc.stdin is not None and not proc.stdin.closed:
            proc.stdin.close()
    except OSError:
        pass
    try:
        if proc.poll() is None:
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except OSError:
                    try:
                        proc.terminate()
                    except OSError:
                        pass
            else:
                try:
                    proc.terminate()
                except OSError:
                    pass
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                if os.name == "posix":
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        try:
                            proc.kill()
                        except OSError:
                            pass
                else:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=2.0)
                except (subprocess.TimeoutExpired, OSError):
                    pass
    finally:
        for pipe in (proc.stdout, proc.stderr):
            try:
                if pipe is not None and not pipe.closed:
                    pipe.close()
            except OSError:
                pass


def probe_stdio_mcp(
    command: Sequence[str],
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    label: str | None = None,
) -> ProbeResult:
    """Spawn a local MCP stdio server and perform read-only `initialize` + `tools/list`."""
    eff_timeout = _validate_timeout(timeout)
    cmd_list = list(command)
    if not cmd_list or not all(isinstance(part, str) and part.strip() for part in cmd_list):
        raise LiveProbeError("Stdio probe command must be a non-empty list of strings.")

    target_label = _sanitize_stdio_target_label(cmd_list, label=label)
    deadline = time.monotonic() + eff_timeout
    proc_env = os.environ.copy()
    if env:
        proc_env.update(env)

    popen_kwargs: dict[str, Any] = {}
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(
            cmd_list,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            cwd=str(cwd) if cwd is not None else None,
            env=proc_env,
            **popen_kwargs,
        )
    except OSError as exc:
        raise LiveProbeError(f"Failed to start stdio MCP server '{target_label}': {exc}") from exc

    stdout_q: queue.Queue[bytes | Exception | None] = queue.Queue()
    stderr_lock = threading.Lock()
    stderr_chunks: list[bytes] = []
    stderr_len = 0

    def _drain_stderr() -> None:
        nonlocal stderr_len
        assert proc.stderr is not None
        try:
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                with stderr_lock:
                    if stderr_len < MAX_STDERR_BYTES:
                        keep = chunk[: MAX_STDERR_BYTES - stderr_len]
                        stderr_chunks.append(keep)
                        stderr_len += len(keep)
        except OSError:
            pass

    def _read_stdout() -> None:
        assert proc.stdout is not None
        try:
            while True:
                raw_line = proc.stdout.readline(MAX_RESPONSE_BYTES + 1)
                if not raw_line:
                    stdout_q.put(None)
                    return
                if len(raw_line) > MAX_RESPONSE_BYTES:
                    stdout_q.put(
                        LiveProbeError(
                            f"MCP stdio response line exceeded {MAX_RESPONSE_BYTES} byte limit."
                        )
                    )
                    return
                stdout_q.put(raw_line)
        except OSError as exc:
            stdout_q.put(LiveProbeError(f"Failed reading from MCP stdio server: {exc}"))

    t_err = threading.Thread(target=_drain_stderr, daemon=True)
    t_out = threading.Thread(target=_read_stdout, daemon=True)
    t_err.start()
    t_out.start()

    def _send(payload: dict[str, Any]) -> None:
        method = str(payload.get("method") or "")
        if method:
            _assert_method_allowed(method)
        assert proc.stdin is not None
        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            proc.stdin.write(encoded)
            proc.stdin.flush()
        except OSError as exc:
            raise LiveProbeError(f"Failed writing to stdio MCP server: {exc}") from exc

    def _send_error_reply(req_id: Any) -> None:
        assert proc.stdin is not None
        reply = {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": "Read-only probe does not execute server requests.",
            },
        }
        try:
            proc.stdin.write((json.dumps(reply, separators=(",", ":")) + "\n").encode("utf-8"))
            proc.stdin.flush()
        except OSError:
            pass

    def _request(req_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        _assert_method_allowed(method)
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        _send(msg)

        noise_lines = 0
        skipped_msgs = 0
        while True:
            rem = _remaining_time(deadline)
            try:
                item = stdout_q.get(timeout=rem)
            except queue.Empty as exc:
                raise LiveProbeError(
                    f"Live MCP stdio probe timed out waiting for {method}."
                ) from exc
            if item is None:
                t_err.join(timeout=min(0.2, max(0.0, deadline - time.monotonic())))
                with stderr_lock:
                    err_tail = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
                suffix = f" ({err_tail[:240]})" if err_tail else ""
                raise LiveProbeError(
                    f"MCP stdio server closed stdout before replying to {method}{suffix}."
                )
            if isinstance(item, Exception):
                raise item
            line = item.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
            if not line:
                continue
            try:
                parsed = _strict_json_loads(line)
            except LiveProbeError as exc:
                if "non-finite" in str(exc):
                    raise
                noise_lines += 1
                if noise_lines > MAX_STDIO_NOISE_LINES:
                    raise LiveProbeError(
                        "MCP stdio server emitted too many non-JSON stdout lines."
                    ) from exc
                continue
            if isinstance(parsed, list):
                if not parsed or not any(isinstance(elem, dict) for elem in parsed):
                    noise_lines += 1
                    if noise_lines > MAX_STDIO_NOISE_LINES:
                        raise LiveProbeError(
                            "MCP stdio server emitted too many non-object stdout lines."
                        )
                    continue
                matched: dict[str, Any] | None = None
                for elem in parsed:
                    if not isinstance(elem, dict):
                        skipped_msgs += 1
                        if skipped_msgs > MAX_STDIO_SKIPPED_MESSAGES:
                            raise LiveProbeError(
                                "MCP stdio server emitted too many unsolicited JSON-RPC messages."
                            )
                        continue
                    if "method" in elem and "id" in elem:
                        skipped_msgs += 1
                        if skipped_msgs > MAX_STDIO_SKIPPED_MESSAGES:
                            raise LiveProbeError(
                                "MCP stdio server emitted too many unsolicited JSON-RPC messages."
                            )
                        _send_error_reply(elem["id"])
                    elif "method" in elem:
                        skipped_msgs += 1
                        if skipped_msgs > MAX_STDIO_SKIPPED_MESSAGES:
                            raise LiveProbeError(
                                "MCP stdio server emitted too many unsolicited JSON-RPC messages."
                            )
                    elif matched is None and _matches_req_id(elem.get("id"), req_id):
                        matched = elem
                    else:
                        skipped_msgs += 1
                        if skipped_msgs > MAX_STDIO_SKIPPED_MESSAGES:
                            raise LiveProbeError(
                                "MCP stdio server emitted too many unsolicited JSON-RPC messages."
                            )
                if matched is not None:
                    return _validate_jsonrpc_result(matched, method)
                continue
            if not isinstance(parsed, dict):
                noise_lines += 1
                if noise_lines > MAX_STDIO_NOISE_LINES:
                    raise LiveProbeError(
                        "MCP stdio server emitted too many non-object stdout lines."
                    )
                continue
            # Refuse server-initiated requests (e.g. sampling/createMessage) without executing.
            if "method" in parsed and "id" in parsed:
                skipped_msgs += 1
                if skipped_msgs > MAX_STDIO_SKIPPED_MESSAGES:
                    raise LiveProbeError(
                        "MCP stdio server emitted too many unsolicited JSON-RPC messages."
                    )
                _send_error_reply(parsed["id"])
                continue
            if "method" in parsed and "id" not in parsed:
                skipped_msgs += 1
                if skipped_msgs > MAX_STDIO_SKIPPED_MESSAGES:
                    raise LiveProbeError(
                        "MCP stdio server emitted too many unsolicited JSON-RPC messages."
                    )
                continue
            if _matches_req_id(parsed.get("id"), req_id):
                return _validate_jsonrpc_result(parsed, method)
            skipped_msgs += 1
            if skipped_msgs > MAX_STDIO_SKIPPED_MESSAGES:
                raise LiveProbeError(
                    "MCP stdio server emitted too many unsolicited JSON-RPC messages."
                )

    try:
        init_res = _request(1, "initialize", _build_initialize_params())
        protocol_version = (
            str(init_res["protocolVersion"])
            if isinstance(init_res.get("protocolVersion"), str)
            else None
        )
        server_info = init_res["serverInfo"] if isinstance(init_res.get("serverInfo"), dict) else {}
        _send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        all_tools: list[ToolSpec] = []
        all_findings: list[Finding] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        req_id = 2

        for _ in range(MAX_LIST_PAGES):
            params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
            list_res = _request(req_id, "tools/list", params)
            req_id += 1
            page_tools, page_findings = _parse_probe_tools(
                list_res.get("tools", []),
                target_label=target_label,
                source="live-stdio",
            )
            all_tools.extend(page_tools)
            all_findings.extend(page_findings)
            if len(all_tools) > MAX_TOOLS_PER_PROBE:
                raise LiveProbeError(
                    f"MCP server returned more than {MAX_TOOLS_PER_PROBE} tools; aborting probe."
                )
            next_cursor = list_res.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor:
                break
            if next_cursor in seen_cursors:
                raise LiveProbeError(
                    "MCP server returned a repeated pagination cursor in tools/list."
                )
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        else:
            raise LiveProbeError(
                f"MCP server exceeded {MAX_LIST_PAGES} pagination pages in tools/list."
            )

        return ProbeResult(
            target_label=target_label,
            transport="stdio",
            tools=all_tools,
            findings=all_findings,
            server_info=server_info,
            protocol_version=protocol_version,
        )
    finally:
        _terminate_process(proc)
        t_out.join(timeout=0.5)
        t_err.join(timeout=0.5)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(
        self,
        max_redirects: int = MAX_HTTP_REDIRECTS,
        sensitive_headers: Iterable[str] = (),
    ) -> None:
        self._max_redirects = max_redirects
        self._count = 0
        self._sensitive_headers = frozenset(
            {"authorization", "proxy-authorization", "cookie", "mcp-session-id"}
        ) | frozenset(h.strip().lower() for h in sensitive_headers if h.strip())

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        self._count += 1
        if self._count > self._max_redirects:
            raise LiveProbeError(f"Exceeded maximum HTTP redirects ({self._max_redirects}).")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in newurl):
            raise LiveProbeError("Blocked redirect URL containing control characters.")
        old_parsed = urllib.parse.urlsplit(req.full_url)
        new_parsed = urllib.parse.urlsplit(newurl)
        old_scheme = old_parsed.scheme.lower()
        new_scheme = new_parsed.scheme.lower()
        if new_scheme not in ("http", "https") or not new_parsed.hostname:
            raise LiveProbeError("Blocked redirect to unsupported or invalid URL.")
        try:
            new_port = new_parsed.port
        except ValueError as exc:
            raise LiveProbeError("Blocked redirect to URL with invalid port.") from exc
        if new_port is not None and not (1 <= new_port <= 65535):
            raise LiveProbeError("Blocked redirect to URL with invalid port.")
        if new_parsed.username is not None or new_parsed.password is not None:
            raise LiveProbeError("Blocked redirect to URL with embedded credentials.")
        if old_scheme == "https" and new_scheme == "http":
            raise LiveProbeError("Blocked insecure HTTPS-to-HTTP redirect.")
        if code in (307, 308) and req.get_method() in ("POST", "DELETE"):
            new_req = urllib.request.Request(
                newurl,
                data=req.data,
                headers=dict(req.headers),
                origin_req_host=req.origin_req_host,
                unverifiable=True,
                method=req.get_method(),
            )
            new_req.unredirected_hdrs = {
                k: v for k, v in req.unredirected_hdrs.items() if k.lower() != "host"
            }
        else:
            new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and _origin_tuple(old_parsed) != _origin_tuple(new_parsed):
            new_req.headers = {
                k: v
                for k, v in new_req.headers.items()
                if k.lower() not in self._sensitive_headers and k.lower() != "host"
            }
            new_req.unredirected_hdrs = {
                k: v
                for k, v in new_req.unredirected_hdrs.items()
                if k.lower() not in self._sensitive_headers
            }
        return new_req


def _set_resp_socket_timeout(resp: Any, remaining: float) -> None:
    cur = resp
    timeout = max(0.01, remaining)
    for _ in range(4):
        sock = getattr(cur, "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            try:
                sock.settimeout(timeout)
            except OSError:
                pass
            return
        nxt = getattr(cur, "raw", None)
        if nxt is None:
            nxt = getattr(cur, "fp", None)
        if nxt is None or nxt is cur:
            return
        cur = nxt


def _read_bounded_bytes(resp: Any, deadline: float, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    read_fn = getattr(resp, "read1", resp.read)
    while True:
        rem = _remaining_time(deadline)
        _set_resp_socket_timeout(resp, rem)
        chunk = read_fn(min(65536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise LiveProbeError(f"MCP HTTP response exceeded {max_bytes} byte limit.")
        chunks.append(chunk)
    return b"".join(chunks)


def _extract_jsonrpc_from_sse(
    resp: Any,
    req_id: int,
    deadline: float,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> dict[str, Any]:
    total = 0
    data_lines: list[str] = []
    event_type = ""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    read_fn = getattr(resp, "read1", resp.read)
    buf = ""
    pending_cr = False
    first_chunk = True

    def _flush_event() -> dict[str, Any] | None:
        nonlocal event_type
        cur_event = event_type
        event_type = ""
        if not data_lines:
            return None
        payload_text = "\n".join(data_lines).strip()
        data_lines.clear()
        if cur_event and cur_event != "message":
            return None
        if not payload_text or payload_text == "[DONE]":
            return None
        parsed = _strict_json_loads(payload_text)
        candidates = parsed if isinstance(parsed, list) else [parsed]
        for cand in candidates:
            if (
                isinstance(cand, dict)
                and _matches_req_id(cand.get("id"), req_id)
                and "method" not in cand
            ):
                return cand
        return None

    def _process_line(line: str) -> dict[str, Any] | None:
        nonlocal event_type
        if line == "":
            return _flush_event()
        if line.startswith("event:"):
            val = line[6:]
            event_type = val[1:] if val.startswith(" ") else val
        elif line.startswith("data:"):
            val = line[5:]
            data_lines.append(val[1:] if val.startswith(" ") else val)
        return None

    def _consume_text(text: str, *, final: bool = False) -> dict[str, Any] | None:
        nonlocal buf, pending_cr, first_chunk
        if first_chunk and text:
            if text.startswith("\ufeff"):
                text = text[1:]
            first_chunk = False
        if pending_cr:
            if text.startswith("\n"):
                text = text[1:]
            pending_cr = False
        buf += text
        i = 0
        n = len(buf)
        line_start = 0
        while i < n:
            ch = buf[i]
            if ch == "\n":
                found = _process_line(buf[line_start:i])
                if found is not None:
                    return found
                i += 1
                line_start = i
            elif ch == "\r":
                found = _process_line(buf[line_start:i])
                if found is not None:
                    return found
                if i + 1 < n:
                    if buf[i + 1] == "\n":
                        i += 2
                    else:
                        i += 1
                    line_start = i
                else:
                    if not final:
                        pending_cr = True
                    i += 1
                    line_start = i
            else:
                i += 1
        buf = buf[line_start:]
        if final:
            if buf:
                found = _process_line(buf)
                buf = ""
                if found is not None:
                    return found
            return _flush_event()
        return None

    while True:
        rem = _remaining_time(deadline)
        _set_resp_socket_timeout(resp, rem)
        chunk = read_fn(min(65536, max_bytes - total + 1))
        if not chunk:
            tail = decoder.decode(b"", final=True)
            found = _consume_text(tail, final=True)
            if found is not None:
                return found
            raise LiveProbeError("SSE stream closed before returning matching JSON-RPC response.")
        total += len(chunk)
        if total > max_bytes:
            raise LiveProbeError(f"MCP HTTP SSE response exceeded {max_bytes} byte limit.")
        decoded = decoder.decode(chunk, final=False)
        if decoded:
            found = _consume_text(decoded, final=False)
            if found is not None:
                return found


def probe_http_mcp(
    url: str,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    headers: dict[str, str] | None = None,
    label: str | None = None,
) -> ProbeResult:
    """Connect to a Streamable HTTP MCP endpoint and perform read-only `tools/list`."""
    eff_timeout = _validate_timeout(timeout)
    orig_origin = _origin_tuple(_validate_http_url(url))
    extra_headers = _validate_header_map(headers)
    secret_values = list(extra_headers.values())
    target_label = (
        f"live://http/{label.strip()}"
        if label and label.strip()
        else _sanitize_http_target_label(url)
    )
    deadline = time.monotonic() + eff_timeout

    def _make_opener() -> urllib.request.OpenerDirector:
        return urllib.request.build_opener(
            _SafeRedirectHandler(sensitive_headers=extra_headers.keys())
        )

    session_id: str | None = None
    protocol_version: str | None = None

    def _post(
        payload: dict[str, Any],
        *,
        expect_reply: bool,
        req_id: int | None = None,
    ) -> dict[str, Any] | None:
        nonlocal session_id
        method = str(payload.get("method") or "")
        _assert_method_allowed(method)
        proto_headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": f"mcp-skill-gate/{__version__}",
        }
        if session_id:
            proto_headers["Mcp-Session-Id"] = session_id
        if protocol_version:
            proto_headers["MCP-Protocol-Version"] = protocol_version
        req_headers = _merge_headers_ci(extra_headers, proto_headers)
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(url.strip(), data=body, headers=req_headers, method="POST")
        opener = _make_opener()
        try:
            with opener.open(req, timeout=_remaining_time(deadline)) as resp:
                status = getattr(resp, "status", 200)
                resp_session = resp.headers.get("Mcp-Session-Id")
                final_url = resp.geturl() if hasattr(resp, "geturl") else url.strip()
                if (
                    resp_session
                    and not session_id
                    and _origin_tuple(urllib.parse.urlsplit(final_url)) == orig_origin
                ):
                    session_id = _validate_header_value_safe(resp_session.strip(), "Mcp-Session-Id")
                if not expect_reply:
                    if status not in (200, 202, 204):
                        raise LiveProbeError(
                            f"MCP server rejected {method} with HTTP status {status}."
                        )
                    return None
                content_type = (resp.headers.get("Content-Type") or "").lower()
                if "text/event-stream" in content_type:
                    assert req_id is not None
                    msg = _extract_jsonrpc_from_sse(resp, req_id, deadline)
                    return _validate_jsonrpc_result(msg, method)
                raw = (
                    _read_bounded_bytes(resp, deadline)
                    .decode("utf-8", errors="replace")
                    .lstrip("\ufeff")
                )
                if not raw.strip():
                    raise LiveProbeError(f"MCP server returned empty body for {method}.")
                parsed = _strict_json_loads(raw)
                if isinstance(parsed, list):
                    matched = next(
                        (
                            item
                            for item in parsed
                            if isinstance(item, dict)
                            and _matches_req_id(item.get("id"), req_id or -1)
                            and "method" not in item
                        ),
                        None,
                    )
                    if matched is None:
                        raise LiveProbeError(f"Batch response missing JSON-RPC id for {method}.")
                    return _validate_jsonrpc_result(matched, method)
                if not isinstance(parsed, dict):
                    raise LiveProbeError(f"MCP server returned non-object JSON for {method}.")
                return _validate_jsonrpc_result(parsed, method)
        except urllib.error.HTTPError as exc:
            raise LiveProbeError(
                f"MCP HTTP probe failed for {method} with HTTP status {exc.code}."
            ) from exc
        except urllib.error.URLError as exc:
            raise LiveProbeError(
                f"MCP HTTP probe connection failed for {method}: {exc.reason}."
            ) from exc
        except TimeoutError as exc:
            raise LiveProbeError(f"MCP HTTP probe timed out during {method}.") from exc
        except (http.client.HTTPException, OSError) as exc:
            raise LiveProbeError(f"MCP HTTP probe transport error during {method}: {exc}.") from exc

    try:
        try:
            init_res = _post(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": _build_initialize_params(),
                },
                expect_reply=True,
                req_id=1,
            )
            assert init_res is not None
            if isinstance(init_res.get("protocolVersion"), str):
                protocol_version = _validate_header_value_safe(
                    init_res["protocolVersion"], "MCP-Protocol-Version"
                )
            server_info = (
                init_res["serverInfo"] if isinstance(init_res.get("serverInfo"), dict) else {}
            )
            _post({"jsonrpc": "2.0", "method": "notifications/initialized"}, expect_reply=False)

            all_tools: list[ToolSpec] = []
            all_findings: list[Finding] = []
            cursor: str | None = None
            seen_cursors: set[str] = set()
            req_id = 2

            for _ in range(MAX_LIST_PAGES):
                params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
                list_res = _post(
                    {"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params},
                    expect_reply=True,
                    req_id=req_id,
                )
                assert list_res is not None
                req_id += 1
                page_tools, page_findings = _parse_probe_tools(
                    list_res.get("tools", []),
                    target_label=target_label,
                    source="live-http",
                )
                all_tools.extend(page_tools)
                all_findings.extend(page_findings)
                if len(all_tools) > MAX_TOOLS_PER_PROBE:
                    raise LiveProbeError(
                        f"MCP server returned more than {MAX_TOOLS_PER_PROBE} tools; "
                        "aborting probe."
                    )
                next_cursor = list_res.get("nextCursor")
                if not isinstance(next_cursor, str) or not next_cursor:
                    break
                if next_cursor in seen_cursors:
                    raise LiveProbeError(
                        "MCP server returned a repeated pagination cursor in tools/list."
                    )
                seen_cursors.add(next_cursor)
                cursor = next_cursor
            else:
                raise LiveProbeError(
                    f"MCP server exceeded {MAX_LIST_PAGES} pagination pages in tools/list."
                )

            return ProbeResult(
                target_label=target_label,
                transport="http",
                tools=all_tools,
                findings=all_findings,
                server_info=server_info,
                protocol_version=protocol_version,
            )
        except LiveProbeError as exc:
            if secret_values:
                raise LiveProbeError(_redact_secrets(str(exc), secret_values)) from None
            raise
    finally:
        if session_id:
            try:
                proto_del_headers: dict[str, str] = {
                    "Mcp-Session-Id": session_id,
                    "User-Agent": f"mcp-skill-gate/{__version__}",
                }
                if protocol_version:
                    proto_del_headers["MCP-Protocol-Version"] = protocol_version
                del_headers = _merge_headers_ci(extra_headers, proto_del_headers)
                del_req = urllib.request.Request(url.strip(), headers=del_headers, method="DELETE")
                rem = min(2.0, max(0.5, deadline - time.monotonic()))
                with _make_opener().open(del_req, timeout=rem):
                    pass
            except Exception:
                pass


def parse_probe_stdio_command(command_str: str, *, _posix: bool | None = None) -> list[str]:
    """Parse a `--probe-stdio` command string safely without shell execution."""
    posix = (os.name != "nt") if _posix is None else _posix
    try:
        parts = shlex.split(command_str, posix=posix)
    except ValueError as exc:
        raise LiveProbeError(f"Invalid --probe-stdio command syntax: {exc}") from exc
    if not posix:
        cleaned: list[str] = []
        for part in parts:
            if len(part) >= 2 and part[0] == part[-1] and part[0] in ('"', "'"):
                part = part[1:-1]
            cleaned.append(part)
        parts = cleaned
    if not parts:
        raise LiveProbeError("--probe-stdio command must not be empty.")
    return parts
