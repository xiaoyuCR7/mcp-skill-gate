"""Output formatters for terminal, JSON, PR comment, SARIF 2.1.0, JUnit XML, and static HTML."""

from mcp_skill_gate.reporters._common import _escape_md_cell, _sanitize_xml, _sarif_uri
from mcp_skill_gate.reporters.html import (
    format_demo_html,
    format_diff_html,
    format_eval_html,
    format_html,
)
from mcp_skill_gate.reporters.json_fmt import (
    format_diff_json,
    format_eval_json,
    format_json,
)
from mcp_skill_gate.reporters.junit import (
    format_diff_junit,
    format_eval_junit,
    format_junit,
)
from mcp_skill_gate.reporters.pr_comment import (
    format_diff_pr_comment,
    format_eval_pr_comment,
    format_pr_comment,
)
from mcp_skill_gate.reporters.sarif import (
    format_diff_sarif,
    format_eval_sarif,
    format_sarif,
)
from mcp_skill_gate.reporters.terminal import (
    format_diff_terminal,
    format_eval_terminal,
    format_terminal,
)

__all__ = [
    "_escape_md_cell",
    "_sanitize_xml",
    "_sarif_uri",
    "format_demo_html",
    "format_diff_html",
    "format_diff_json",
    "format_diff_junit",
    "format_diff_pr_comment",
    "format_diff_sarif",
    "format_diff_terminal",
    "format_eval_html",
    "format_eval_json",
    "format_eval_junit",
    "format_eval_pr_comment",
    "format_eval_sarif",
    "format_eval_terminal",
    "format_html",
    "format_json",
    "format_junit",
    "format_pr_comment",
    "format_sarif",
    "format_terminal",
]
