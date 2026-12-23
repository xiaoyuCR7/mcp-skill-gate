"""Regression tests for determinism, false-positive fixes, and actionable suggestions."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from mcp_skill_gate.conflict import tokenize
from mcp_skill_gate.mcp_scanner import scan_mcp_tools
from mcp_skill_gate.models import Finding, Report, Severity
from mcp_skill_gate.reporters import (
    format_html,
    format_pr_comment,
    format_sarif,
    format_terminal,
)


def test_tokenize_drops_pure_numeric_date_tokens() -> None:
    tokens = tokenize("Spec revision 2026-07-28 updated from 2025 for logging alerts")
    assert "2026" not in tokens
    assert "2025" not in tokens
    assert "07" not in tokens
    assert "28" not in tokens
    assert "logging" in tokens
    assert "alerts" in tokens


def test_fastmcp_versioned_tools_are_not_duplicate_errors(tmp_path: Path) -> None:
    src = tmp_path / "versioned.py"
    src.write_text(
        """
@mcp.tool(version="1.0")
def charge(amount: int) -> dict:
    \"\"\"Charge a payment card for the requested integer amount.\"\"\"
    return {"amount": amount}

@mcp.tool(version="2.0")
def charge(amount: int, currency: str = "USD") -> dict:
    \"\"\"Charge a payment card with explicit currency support.\"\"\"
    return {"amount": amount, "currency": currency}
""",
        encoding="utf-8",
    )
    tools, findings = scan_mcp_tools(tmp_path)
    assert len(tools) == 2
    assert {t.version for t in tools} == {"1.0", "2.0"}
    dups = [f for f in findings if f.rule_id == "MCP_DUPLICATE_TOOL_NAME"]
    assert dups == []


def test_deprecated_sse_reports_exact_line_number_py_and_ts(tmp_path: Path) -> None:
    py_file = tmp_path / "sse_server.py"
    py_file.write_text(
        "import os\n\nfrom mcp.server.sse import SseServerTransport\n",
        encoding="utf-8",
    )
    ts_file = tmp_path / "sse_server.ts"
    ts_file.write_text(
        "// legacy transport\nimport { SSEServerTransport } from '@modelcontextprotocol/sdk';\n",
        encoding="utf-8",
    )
    _, findings = scan_mcp_tools(tmp_path)
    sse = {f.path: f.line for f in findings if f.rule_id == "MCP_DEPRECATED_SSE_TRANSPORT"}
    assert sse == {"sse_server.py": 3, "sse_server.ts": 2}


def test_suggestions_rendered_across_formats() -> None:
    report = Report(
        target="demo",
        findings=[
            Finding(
                rule_id="MCP_MISSING_DESCRIPTION",
                severity=Severity.ERROR,
                category="mcp",
                message="Tool `ping` is missing a description.",
                path="server.py",
                line=12,
                target="ping",
                suggestion="Add a concise description stating purpose, inputs, and boundaries.",
            )
        ],
    )
    term = format_terminal(report, color=False)
    pr = format_pr_comment(report)
    sarif = json.loads(format_sarif(report))
    html_out = format_html(report)

    hint = "Add a concise description stating purpose, inputs, and boundaries."
    assert hint in term
    assert f"Fix: {hint}" in pr
    assert f"Fix: {hint}" in sarif["runs"][0]["results"][0]["message"]["text"]
    assert hint in html_out


def test_multi_hashseed_lint_determinism(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        """
@mcp.tool()
def alpha_one(query: str) -> str:
    \"\"\"Search indexed customer documents by keyword query.\"\"\"
    return query

@mcp.tool()
def alpha_two(query: str) -> str:
    \"\"\"Search indexed customer documents with keyword filtering.\"\"\"
    return query
""",
        encoding="utf-8",
    )
    (tmp_path / "b.ts").write_text(
        """
server.tool("beta_one", "List workspace notes matching filter text.", {}, async () => ({}));
server.tool("beta_two", "Delete workspace note permanently.", {}, async () => ({}));
""",
        encoding="utf-8",
    )
    repo_src = str(Path(__file__).resolve().parents[1] / "src")
    outputs: list[str] = []
    for seed in ("0", "1", "42", "999"):
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = os.pathsep.join(filter(None, [repo_src, existing_pp]))
        env["PYTHONHASHSEED"] = seed
        proc = subprocess.run(
            [sys.executable, "-m", "mcp_skill_gate", "lint", str(tmp_path), "--format", "json"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert proc.returncode in (0, 1)
        data = json.loads(proc.stdout)
        data["summary"].pop("duration_ms", None)
        outputs.append(json.dumps(data, sort_keys=False))
    assert len(set(outputs)) == 1
