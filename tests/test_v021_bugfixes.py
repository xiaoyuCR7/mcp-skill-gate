"""Regression tests for v0.2.1 pre-release bugfixes (surrogates, PR escaping, BOM, scoping)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from mcp_skill_gate.cassette import Cassette
from mcp_skill_gate.cli import main
from mcp_skill_gate.config import (
    finding_fingerprint,
    load_baseline,
    load_config,
    resolve_server_scope,
)
from mcp_skill_gate.diff import ArgMutation, DiffReport, RoutingChange, diff_report_files
from mcp_skill_gate.evaluator import CaseResult, CaseTrace, EvalReport, ToolCall
from mcp_skill_gate.models import Finding, Report, Severity
from mcp_skill_gate.reporters import (
    format_diff_html,
    format_diff_junit,
    format_diff_pr_comment,
    format_diff_sarif,
    format_diff_terminal,
    format_eval_html,
    format_eval_junit,
    format_eval_pr_comment,
    format_eval_sarif,
    format_eval_terminal,
    format_html,
    format_json,
    format_junit,
    format_pr_comment,
    format_sarif,
    format_terminal,
)
from mcp_skill_gate.runner import run_layer0_audit
from mcp_skill_gate.scanners.ts_mcp import TsJsMCPScanner
from mcp_skill_gate.spec import EvalCase, load_eval_suite

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def test_lone_surrogates_sanitized_in_json_scanner_and_all_reporters(
    tmp_path: Path,
    capsys,
) -> None:
    tools_json = tmp_path / "tools.json"
    tools_json.write_text(
        '{"tools": [{'
        '"name": "Bad\\uD800Tool", '
        '"description": "Surrogate \\uD800 desc 🚀 \\uD83D\\uDE80.", '
        '"inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}'
        "}]}",
        encoding="utf-8",
    )
    claude_json = tmp_path / "claude.json"
    claude_json.write_text(
        '{"projects": {"/proj/\\uD800bad": {"mcpServers": {"srv": {"command": "echo"}}}}}',
        encoding="utf-8",
    )

    report = run_layer0_audit(tmp_path)
    assert report.tools
    assert not _SURROGATE_RE.search(report.tools[0].name)
    assert not _SURROGATE_RE.search(report.tools[0].description)
    assert "\ufffd" in report.tools[0].name
    assert "🚀" in report.tools[0].description

    baseline_path = tmp_path / "baseline.json"
    rc_write = main(["lint", str(tmp_path), "--write-baseline", str(baseline_path)])
    assert rc_write in (0, 1)
    assert baseline_path.is_file()
    capsys.readouterr()

    for fmt in ("terminal", "json", "sarif", "html", "junit", "pr-comment"):
        rc = main(
            [
                "lint",
                str(tmp_path),
                "--format",
                fmt,
                "--baseline",
                str(baseline_path),
            ]
        )
        assert rc == 0, f"Unexpected exit code {rc} for format {fmt}"
        out = capsys.readouterr().out
        out.encode("utf-8")
        assert not _SURROGATE_RE.search(out)
        if fmt == "sarif":
            json.loads(out)
        elif fmt == "junit":
            ET.fromstring(out)
        elif fmt == "json":
            parsed = json.loads(out)
            assert "🚀" in parsed["tools"][0]["description"]

    # Programmatic reports containing raw lone surrogates across all formatters.
    bad_finding = Finding(
        rule_id="RULE_X",
        severity=Severity.ERROR,
        category="mcp",
        message="raw \ud800 msg",
        path="bad\ud800.json",
        line=1,
        target="t\ud800",
        suggestion="fix \udfff",
    )
    assert len(finding_fingerprint(bad_finding)) == 24
    prog_report = Report(target="t\ud800", findings=[bad_finding])
    for fn in (
        lambda r: format_terminal(r, color=False),
        format_json,
        format_sarif,
        format_html,
        format_junit,
        format_pr_comment,
    ):
        rendered = fn(prog_report)
        rendered.encode("utf-8")
        assert not _SURROGATE_RE.search(rendered)
    ET.fromstring(format_junit(prog_report))
    json.loads(format_sarif(prog_report))

    eval_report = EvalReport(
        suite_name="s\ud800",
        backend="offline",
        suite_path="suite\ud800.yaml",
        results=[
            CaseResult(
                case=EvalCase(id="c\ud800", prompt="p"),
                trace=CaseTrace(
                    case_id="c\ud800",
                    selected_skill="sk\ud800",
                    called_tools=[ToolCall(name="tl\ud800", args={"k": "v\udfff"})],
                ),
                passed=False,
                failures=["fail \ud800"],
            )
        ],
    )
    for fn in (
        lambda r: format_eval_terminal(r, color=False),
        format_eval_html,
        format_eval_pr_comment,
        format_eval_junit,
        format_eval_sarif,
    ):
        rendered = fn(eval_report)
        rendered.encode("utf-8")
        assert not _SURROGATE_RE.search(rendered)
    ET.fromstring(format_eval_junit(eval_report))
    json.loads(format_eval_sarif(eval_report))

    diff_report = DiffReport(
        kind="lint",
        baseline_label="b\ud800.json",
        candidate_label="c\ud800.json",
        verdict="REGRESSION",
        reasons=["reason \ud800"],
        routing_changes=[
            RoutingChange(case_id="c\ud800", field="skill", baseline="a\ud800", candidate="b\udfff")
        ],
        arg_mutations=[
            ArgMutation(
                case_id="c\ud800",
                tool="tl\ud800",
                baseline_args={"a": "\ud800"},
                candidate_args={"a": "\udfff"},
            )
        ],
        deltas={
            "new_findings": [
                {
                    "severity": "error",
                    "rule_id": "R\ud800",
                    "path": "p\ud800.py",
                    "line": 1,
                    "message": "m\udfff",
                }
            ]
        },
    )
    for fn in (
        lambda r: format_diff_terminal(r, color=False),
        format_diff_html,
        format_diff_pr_comment,
        format_diff_junit,
        format_diff_sarif,
    ):
        rendered = fn(diff_report)
        rendered.encode("utf-8")
        assert not _SURROGATE_RE.search(rendered)
    ET.fromstring(format_diff_junit(diff_report))
    json.loads(format_diff_sarif(diff_report))


def test_pr_comment_escapes_html_tags_and_backticks_preserving_compat() -> None:
    f_html = Finding(
        rule_id="SEC_TOOL_POISONING",
        severity=Severity.ERROR,
        category="security",
        message="Uses <IMPORTANT> and <script>alert(1)</script></td>",
        path="dir|name/bad`file.py",
        line=7,
        target="bad`tool",
        suggestion="Remove <img src=x onerror=1> now",
    )
    f_compat = Finding(
        rule_id="RULE_X",
        severity=Severity.WARNING,
        category="skill",
        message="msg | with\nnewline",
        path="dir|name/SKILL.md",
        line=10,
        target="sk",
        suggestion="fix | pipe\nline",
    )
    md = format_pr_comment(Report(target="t", findings=[f_html, f_compat]))

    # Unescaped raw HTML tags from finding text must be escaped.
    assert "<script>" not in md
    assert "<IMPORTANT>" not in md
    assert "</td>" not in md
    assert "<img " not in md
    assert "&lt;script&gt;alert(1)&lt;/script&gt;&lt;/td&gt;" in md
    assert "&lt;IMPORTANT&gt;" in md
    assert "&lt;img src=x onerror=1&gt;" in md
    # Structural HTML produced by reporter remains intact.
    assert "<br><sub>Fix: " in md
    # Inner backticks use double-backtick CommonMark fencing.
    assert "``dir\\|name/bad`file.py:7``" in md
    # Existing pipe/newline escaping stays backward-compatible.
    assert "`dir\\|name/SKILL.md:10`" in md
    assert "msg \\| with newline" in md
    assert "fix \\| pipe line" in md

    eval_report = EvalReport(
        suite_name="suite`name",
        backend="offline",
        results=[
            CaseResult(
                case=EvalCase(id="`edge`", prompt="p"),
                trace=CaseTrace(
                    case_id="`edge`",
                    selected_skill="sk`1",
                    called_tools=[ToolCall(name="t`a")],
                ),
                passed=False,
                failures=["expected <tool> got <script>x</script>"],
            )
        ],
    )
    eval_md = format_eval_pr_comment(eval_report)
    assert "<tool>" not in eval_md
    assert "<script>" not in eval_md
    assert "&lt;tool&gt;" in eval_md
    assert "&lt;script&gt;x&lt;/script&gt;" in eval_md
    assert "`` `edge` ``" in eval_md
    assert "``suite`name``" in eval_md

    diff_report = DiffReport(
        kind="lint",
        baseline_label="base`1.json",
        candidate_label="`cand`.json",
        verdict="REGRESSION",
        reasons=["bad <tag> & <script>1</script>"],
        deltas={
            "new_findings": [
                {
                    "severity": "error",
                    "rule_id": "R1",
                    "path": "a`b.py",
                    "line": 2,
                    "message": "Injected <img src=x>",
                }
            ],
            "catalog_changes": {
                "breaking_schema_changes": [
                    {
                        "severity": "error",
                        "kind": "param_removed",
                        "tool": "`edge`",
                        "param": "p`1",
                        "detail": "Removed <script>param</script>",
                    }
                ]
            },
        },
    )
    diff_md = format_diff_pr_comment(diff_report)
    assert "<tag>" not in diff_md
    assert "<script>" not in diff_md
    assert "<img " not in diff_md
    assert "&lt;tag&gt;" in diff_md
    assert "&lt;script&gt;param&lt;/script&gt;" in diff_md
    assert "`` `edge` ``" in diff_md
    assert "``a`b.py:2``" in diff_md


def test_utf8_bom_accepted_by_config_baseline_diff_spec_and_cassette(tmp_path: Path) -> None:
    bom = b"\xef\xbb\xbf"

    cfg_path = tmp_path / ".mcp-skill-gate.yaml"
    cfg_path.write_bytes(bom + b"ignore_rules:\n  - SKILL_LONG_BODY\n")
    cfg = load_config(cfg_path)
    assert "SKILL_LONG_BODY" in cfg.ignore_rules

    bl_path = tmp_path / "baseline.json"
    bl_path.write_bytes(bom + json.dumps({"fingerprints": ["abc123"]}).encode())
    fps = load_baseline(bl_path)
    assert fps == {"abc123"}

    base_rep = tmp_path / "base.json"
    cand_rep = tmp_path / "cand.json"
    payload = json.dumps({"kind": "lint", "findings": [], "summary": {"errors": 0}}).encode()
    base_rep.write_bytes(bom + payload)
    cand_rep.write_bytes(bom + payload)
    diff_res = diff_report_files(base_rep, cand_rep)
    assert diff_res.verdict == "PASS"

    suite_path = tmp_path / "skill-eval.yaml"
    suite_path.write_bytes(
        bom + (b'version: "1"\nname: bom-suite\ncases:\n  - id: c1\n    prompt: "hello"\n')
    )
    suite = load_eval_suite(suite_path)
    assert suite.name == "bom-suite"

    cassette_path = tmp_path / "eval.cassette.jsonl"
    entry = {
        "case_id": "c1",
        "fingerprint": "fp1",
        "request": {"prompt": "hello"},
        "response": {
            "case_id": "c1",
            "selected_skill": None,
            "called_tools": [],
            "steps": 1,
            "input_tokens": 10,
            "output_tokens": 5,
            "cost_usd": 0.0,
            "latency_ms": 1.0,
            "backend": "offline",
            "raw_output": "",
        },
    }
    cassette_path.write_bytes(bom + (json.dumps(entry) + "\n").encode())
    cassette = Cassette(cassette_path, mode="replay")
    assert len(cassette.entries) == 1


def test_resolve_server_scope_isolates_go_and_rust_examples(tmp_path: Path) -> None:
    examples = tmp_path / "examples"
    examples.mkdir()

    go_src = """package main

import "github.com/mark3labs/mcp-go/mcp"

func main() {
    _ = mcp.NewTool("get_status", mcp.WithDescription("Returns current server status."))
}
"""
    (examples / "server_a.go").write_text(go_src, encoding="utf-8")
    (examples / "server_b.go").write_text(go_src, encoding="utf-8")

    rust_src = """use rmcp::tool;

#[tool(description = "Returns current server status.")]
async fn get_status() {}
"""
    (examples / "server_a.rs").write_text(rust_src, encoding="utf-8")
    (examples / "server_b.rs").write_text(rust_src, encoding="utf-8")

    assert resolve_server_scope("examples/server_a.go", tmp_path, kind="tool") == (
        "examples/server_a.go"
    )
    assert resolve_server_scope("examples/server_b.go", tmp_path, kind="tool") == (
        "examples/server_b.go"
    )
    assert resolve_server_scope("examples/server_a.rs", tmp_path, kind="tool") == (
        "examples/server_a.rs"
    )
    assert resolve_server_scope("examples/server_b.rs", tmp_path, kind="tool") == (
        "examples/server_b.rs"
    )

    report = run_layer0_audit(tmp_path)
    assert not any(f.rule_id == "MCP_DUPLICATE_TOOL_NAME" for f in report.findings)


def test_ts_scanner_ignores_fake_tools_and_sse_in_strings(tmp_path: Path) -> None:
    app = tmp_path / "app.ts"
    app.write_text(
        """
const doc1 = 'server.tool("fake_single", "fake description", {}, async () => {})';
const doc2 = `server.registerTool("fake_tpl", { description: "fake" }, async () => {})`;
const doc3 = "new SSEServerTransport('/sse', res)";
// server.tool("fake_comment", "comment desc", {}, async () => {})
server.registerTool(
  "real_tool",
  { description: "Fetches verified widget status.", inputSchema: {} },
  async () => ({ content: [] }),
);
""",
        encoding="utf-8",
    )
    result = TsJsMCPScanner().scan(tmp_path)
    assert [t.name for t in result.tools] == ["real_tool"]
    assert not any(f.rule_id == "MCP_DEPRECATED_SSE_TRANSPORT" for f in result.findings)


def test_json_config_rejects_non_standard_nan_and_infinity(tmp_path: Path) -> None:
    from mcp_skill_gate.scanners.go_mcp import _parse_go_raw_schema
    from mcp_skill_gate.scanners.json_config import JsonConfigMCPScanner
    from mcp_skill_gate.scanners.rust_mcp import _parse_json_macro

    bad_tools = tmp_path / "tools.json"
    bad_tools.write_text(
        '{"tools": [{"name": "t1", "description": "desc", '
        '"inputSchema": {"type": "object", "default": NaN}}]}',
        encoding="utf-8",
    )
    bad_inf = tmp_path / "inf_tools.json"
    bad_inf.write_text(
        '{"tools": [{"name": "t2", "description": "desc", '
        '"inputSchema": {"type": "object", "min": -Infinity, "max": Infinity}}]}',
        encoding="utf-8",
    )
    bad_jsonc = tmp_path / ".mcp.json"
    bad_jsonc.write_text(
        '// comment\n{"mcpServers": {"s": {"command": "echo", "timeout": Infinity}}}\n',
        encoding="utf-8",
    )
    bad_server = tmp_path / "server.json"
    bad_server.write_text('{"name": "io.test/srv", "score": NaN}\n', encoding="utf-8")
    good_dir = tmp_path / "good"
    good_dir.mkdir()
    (good_dir / "tools.json").write_text(
        '{"tools": [{"name": "nan_text_tool", '
        '"description": "Handles literal NaN and Infinity strings safely.", '
        '"inputSchema": {"type": "object", "properties": {"label": {"type": "string"}}}}]}',
        encoding="utf-8",
    )

    res = JsonConfigMCPScanner().scan(tmp_path)
    assert [t.name for t in res.tools] == ["nan_text_tool"]
    assert res.configs_scanned == 0
    invalid_paths = {f.path for f in res.findings if f.rule_id == "MCP_INVALID_JSON"}
    assert invalid_paths == {"tools.json", "inf_tools.json", ".mcp.json", "server.json"}

    # Go and Rust raw JSON schema helpers also reject NaN/Infinity.
    assert _parse_go_raw_schema('`{"type":"object","x":NaN}`', {}) is None
    assert _parse_go_raw_schema('`{"type":"object","x":Infinity}`', {}) is None
    assert _parse_json_macro('json!({"type": "object", "x": NaN})') is None
    assert _parse_json_macro('json!({"type": "object", "x": -Infinity})') is None


def test_html_reporters_include_overflow_wrap_for_long_unbroken_tokens() -> None:
    from mcp_skill_gate.reporters import format_demo_html

    long_token = "super_long_unbroken_identifier_" * 10
    lint_rep = Report(
        target=f"live://stdio/{long_token}",
        findings=[
            Finding(
                rule_id="MCP_SHORT_DESCRIPTION",
                severity=Severity.WARNING,
                category="mcp",
                message=f"Tool {long_token} description too short.",
                path=f"pkg/{long_token}.go",
                line=1,
                target=long_token,
                suggestion=f"Rename {long_token}.",
            )
        ],
    )
    eval_rep = EvalReport(
        suite_name=long_token,
        backend="offline",
        results=[
            CaseResult(
                case=EvalCase(id=long_token, prompt="p"),
                trace=CaseTrace(
                    case_id=long_token,
                    selected_skill=long_token,
                    called_tools=[ToolCall(name=long_token)],
                ),
                passed=True,
            )
        ],
    )
    diff_rep = DiffReport(
        kind="lint",
        baseline_label=long_token,
        candidate_label=long_token,
        verdict="PASS",
    )

    for rendered in (
        format_html(lint_rep),
        format_eval_html(eval_rep),
        format_diff_html(diff_rep),
        format_demo_html(lint_rep, eval_rep, diff_rep),
    ):
        assert "overflow-wrap: anywhere;" in rendered
        assert "white-space: nowrap;" in rendered
        assert "<script" not in rendered
        assert long_token in rendered


def test_terminal_reporters_strip_untrusted_ansi_and_control_sequences() -> None:
    from mcp_skill_gate.live_probe import ProbeResult
    from mcp_skill_gate.models import ToolSpec
    from mcp_skill_gate.runner import run_live_probe_audit

    evil_name = "bad\x1b[36m\x1b[2J\x9b2J\x1bc\r\x08tool\n  PASS"
    evil_desc = (
        "\x1b]8;;https://evil.test\x07click\x1b]8;;\x07 "
        "\x1b]52;c;ZGF0YQ==\x07 "
        "\x1bP1$r\x1b\\ "
        "Short.\n  [PASS] fake"
    )
    probe = ProbeResult(
        target_label="live://stdio/evil\x1b[2Jsrv",
        transport="stdio",
        tools=[
            ToolSpec(
                name=evil_name,
                description=evil_desc,
                title="Title\x1b[35mX\x07",
                input_schema={"type": "object"},
                path="live://stdio/evil\x1b[2Jsrv",
                source="live-stdio",
            )
        ],
    )
    report = run_live_probe_audit(probe)

    plain = format_terminal(report, color=False)
    for bad_seq in ("\x1b", "\x9b", "\x9d", "\r", "\x08", "\x07", "2J", "]8;;", "]52;", "badc"):
        assert bad_seq not in plain, f"Unexpected {bad_seq!r} in plain terminal output: {plain!r}"
    assert "\n  PASS" not in plain

    colored = format_terminal(report, color=True)
    # Our own styling ANSI codes remain intact.
    assert "\033[1m" in colored
    # Untrusted injected sequences must not survive.
    for bad_seq in (
        "\x9b",
        "\x9d",
        "\r",
        "\x08",
        "\x07",
        "2J",
        "]8;;",
        "]52;",
        "\x1bc",
        "\x1b[36m",
        "badc",
    ):
        assert bad_seq not in colored, f"Unexpected {bad_seq!r} in colored output: {colored!r}"
    assert "\n  PASS" not in colored

    eval_rep = EvalReport(
        suite_name="s\x1b[2J",
        backend="offline\x1b]8;;https://evil.test\x07x\x1b]8;;\x07",
        results=[
            CaseResult(
                case=EvalCase(id="c\x1b[31m1\r2", prompt="p"),
                trace=CaseTrace(
                    case_id="c\x1b[31m1\r2",
                    selected_skill="sk\x9b2J",
                    called_tools=[ToolCall(name="tl\x1bc")],
                ),
                passed=False,
                failures=["boom\x1b[2J\n  PASS"],
            )
        ],
    )
    eval_plain = format_eval_terminal(eval_rep, color=False)
    for bad_seq in ("\x1b", "\x9b", "\r", "\x07", "2J", "]8;;"):
        assert bad_seq not in eval_plain

    diff_rep = DiffReport(
        kind="lint",
        baseline_label="b\x1b[2J.json",
        candidate_label="c\x1b]52;c;YQ==\x07.json",
        verdict="REGRESSION",
        reasons=["bad\x1b[31m\n  PASS"],
        routing_changes=[
            RoutingChange(
                case_id="c\x1b[2J",
                field="skill\x07",
                baseline="a\r",
                candidate="b\x9b2J",
            )
        ],
        arg_mutations=[
            ArgMutation(
                case_id="c\x1b[2J",
                tool="tl\x1bc",
                baseline_args={"a": "\x1b[31m"},
                candidate_args={"a": "\x08"},
            )
        ],
        deltas={
            "new_findings": [
                {
                    "severity": "error",
                    "rule_id": "R\x1b[2J",
                    "path": "p\x07.go",
                    "line": 1,
                    "message": "m\x1b[31m\r",
                }
            ],
            "catalog_changes": {
                "added_tools": ["t\x1b[2J"],
                "removed_tools": ["r\x07"],
                "added_skills": ["s\x9b2J"],
                "removed_skills": ["q\x1bc"],
                "breaking_schema_changes": [
                    {
                        "severity": "error",
                        "kind": "param_removed\x1b[2J",
                        "path": "t\x07.p",
                        "detail": "removed\r\n  PASS",
                    }
                ],
            },
        },
    )
    diff_plain = format_diff_terminal(diff_rep, color=False)
    for bad_seq in ("\x1b", "\x9b", "\r", "\x08", "\x07", "2J", "]52;"):
        assert bad_seq not in diff_plain
