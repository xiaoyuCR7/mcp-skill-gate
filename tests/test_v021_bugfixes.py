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
