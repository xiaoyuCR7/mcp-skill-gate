"""mcp-skill-gate: static lint, eval replay, and regression gate for MCP & SKILL.md."""

from mcp_skill_gate._version import __version__
from mcp_skill_gate.cassette import Cassette, CassetteEntry, CassetteError, CassetteMismatchError
from mcp_skill_gate.diff import DiffReport, diff_report_files, diff_reports
from mcp_skill_gate.evaluator import (
    CaseResult,
    CaseTrace,
    EvalReport,
    OfflineHeuristicBackend,
    RunnerBackend,
    ToolCall,
    evaluate_suite,
)
from mcp_skill_gate.models import Collision, Finding, Report, Severity, SkillSpec, ToolSpec
from mcp_skill_gate.spec import EvalCase, EvalSuite, SpecValidationError, load_eval_suite

__all__ = [
    "__version__",
    "CaseResult",
    "CaseTrace",
    "Cassette",
    "CassetteEntry",
    "CassetteError",
    "CassetteMismatchError",
    "Collision",
    "DiffReport",
    "EvalCase",
    "EvalReport",
    "EvalSuite",
    "Finding",
    "OfflineHeuristicBackend",
    "Report",
    "RunnerBackend",
    "Severity",
    "SkillSpec",
    "SpecValidationError",
    "ToolCall",
    "ToolSpec",
    "diff_report_files",
    "diff_reports",
    "evaluate_suite",
    "load_eval_suite",
]

