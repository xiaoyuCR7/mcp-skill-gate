"""JSON formatters for Layer 0 lint, eval, and diff reports."""

from __future__ import annotations

import json

from mcp_skill_gate.diff import DiffReport
from mcp_skill_gate.evaluator import EvalReport
from mcp_skill_gate.models import Report


def format_json(report: Report) -> str:
    """Serialize Layer 0 lint report as deterministic pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


def format_eval_json(report: EvalReport) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


def format_diff_json(report: DiffReport) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)
