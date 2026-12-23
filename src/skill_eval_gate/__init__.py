"""skill-eval-gate: Layer 0 static lint & conflict detector for MCP & SKILL.md."""

from skill_eval_gate.models import Collision, Finding, Report, Severity, SkillSpec, ToolSpec

__all__ = [
    "Collision",
    "Finding",
    "Report",
    "Severity",
    "SkillSpec",
    "ToolSpec",
    "__version__",
]

__version__ = "0.1.0"
