"""mcp-skill-gate: static lint, eval replay, and regression gate for MCP & SKILL.md."""

from mcp_skill_gate._version import __version__
from mcp_skill_gate.autofix import FixAction, FixResult, apply_safe_fixes
from mcp_skill_gate.cassette import Cassette, CassetteEntry, CassetteError, CassetteMismatchError
from mcp_skill_gate.config import GateConfig, load_config
from mcp_skill_gate.conflict import detect_collisions
from mcp_skill_gate.diff import DiffReport, diff_report_files, diff_reports
from mcp_skill_gate.evaluator import (
    CaseResult,
    CaseTrace,
    CassetteBackend,
    EvalReport,
    OfflineHeuristicBackend,
    RunnerBackend,
    ToolCall,
    evaluate_suite,
)
from mcp_skill_gate.installed import run_installed_audit
from mcp_skill_gate.live_backends import (
    AnthropicCompatibleBackend,
    LiveBackendError,
    OpenAICompatibleBackend,
)
from mcp_skill_gate.live_probe import (
    LiveProbeError,
    ProbeResult,
    probe_http_mcp,
    probe_stdio_mcp,
)
from mcp_skill_gate.mcp_scanner import scan_mcp_tools
from mcp_skill_gate.models import Collision, Finding, Report, Severity, SkillSpec, ToolSpec
from mcp_skill_gate.runner import run_layer0_audit, run_live_probe_audit
from mcp_skill_gate.scanners import (
    MCPScanner,
    ScannerRegistry,
    ScanResult,
    get_default_mcp_scanners,
)
from mcp_skill_gate.security_scanner import scan_security
from mcp_skill_gate.skill_scanner import scan_skills
from mcp_skill_gate.spec import EvalCase, EvalSuite, SpecValidationError, load_eval_suite

__all__ = [
    "__version__",
    "AnthropicCompatibleBackend",
    "CaseResult",
    "CaseTrace",
    "Cassette",
    "CassetteBackend",
    "CassetteEntry",
    "CassetteError",
    "CassetteMismatchError",
    "Collision",
    "DiffReport",
    "EvalCase",
    "EvalReport",
    "EvalSuite",
    "Finding",
    "FixAction",
    "FixResult",
    "GateConfig",
    "LiveBackendError",
    "LiveProbeError",
    "MCPScanner",
    "OfflineHeuristicBackend",
    "OpenAICompatibleBackend",
    "ProbeResult",
    "Report",
    "RunnerBackend",
    "ScanResult",
    "ScannerRegistry",
    "Severity",
    "SkillSpec",
    "SpecValidationError",
    "ToolCall",
    "ToolSpec",
    "apply_safe_fixes",
    "detect_collisions",
    "diff_report_files",
    "diff_reports",
    "evaluate_suite",
    "get_default_mcp_scanners",
    "load_config",
    "load_eval_suite",
    "probe_http_mcp",
    "probe_stdio_mcp",
    "run_installed_audit",
    "run_layer0_audit",
    "run_live_probe_audit",
    "scan_mcp_tools",
    "scan_security",
    "scan_skills",
]
