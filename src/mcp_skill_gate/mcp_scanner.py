"""Layer 0 static scanner facade for MCP tool schemas and client configs."""

from __future__ import annotations

from pathlib import Path

from mcp_skill_gate.models import Finding, ToolSpec
from mcp_skill_gate.scanners import DEFAULT_MCP_SCANNER_REGISTRY
from mcp_skill_gate.scanners.base import (
    IGNORED_DIRS,
    MAX_SOURCE_BYTES,
    TEST_FIXTURE_DIRS,
    display_path,
)
from mcp_skill_gate.scanners.json_config import (
    REVERSE_DNS_SERVER_RE,
    _audit_mcp_servers_config,
    _audit_server_entry,
    _extract_json_tools,
    _looks_like_mcp_tool_dict,
    _strip_jsonc,
    audit_toml_mcp_config,
)
from mcp_skill_gate.scanners.python_mcp import (
    _find_python_sse_line,
    _python_tools_from_ast,
)
from mcp_skill_gate.scanners.tool_audit import (
    GUARDRAIL_CUES,
    MIN_TOOL_DESCRIPTION_CHARS,
    RISKY_NAME_PHRASES,
    RISKY_NAME_TOKENS,
    VALID_TOOL_NAME_RE,
    _has_destructive_description,
    _has_mutating_description,
    _is_risky_tool_name,
    _is_unambiguous_mutation_name,
    audit_single_tool,
    audit_tool_catalog,
)


def scan_mcp_tools_with_stats(
    target: Path,
    *,
    cross_server: bool = False,
    ignore_paths: list[str] | None = None,
) -> tuple[list[ToolSpec], list[Finding], int]:
    """Scan MCP manifests, configs, and supported source files via the scanner registry.

    Returns (tools, findings, configs_scanned).
    """
    result = DEFAULT_MCP_SCANNER_REGISTRY.scan_all(target, ignore_paths=ignore_paths)
    findings = list(result.findings)
    findings.extend(
        audit_tool_catalog(
            result.tools,
            target_label=display_path(target, target) if target.is_file() else ".",
            is_file=target.is_file(),
            cross_server=cross_server,
            scope_target=target,
        )
    )
    return result.tools, findings, result.configs_scanned


def scan_mcp_tools(
    target: Path,
    *,
    cross_server: bool = False,
    ignore_paths: list[str] | None = None,
) -> tuple[list[ToolSpec], list[Finding]]:
    """Scan MCP manifests, configs, and supported source files."""
    tools, findings, _ = scan_mcp_tools_with_stats(
        target,
        cross_server=cross_server,
        ignore_paths=ignore_paths,
    )
    return tools, findings


__all__ = [
    "GUARDRAIL_CUES",
    "IGNORED_DIRS",
    "MAX_SOURCE_BYTES",
    "MIN_TOOL_DESCRIPTION_CHARS",
    "REVERSE_DNS_SERVER_RE",
    "RISKY_NAME_PHRASES",
    "RISKY_NAME_TOKENS",
    "TEST_FIXTURE_DIRS",
    "VALID_TOOL_NAME_RE",
    "_audit_mcp_servers_config",
    "_audit_server_entry",
    "_extract_json_tools",
    "_find_python_sse_line",
    "_has_destructive_description",
    "_has_mutating_description",
    "_is_risky_tool_name",
    "_is_unambiguous_mutation_name",
    "_looks_like_mcp_tool_dict",
    "_python_tools_from_ast",
    "_strip_jsonc",
    "audit_single_tool",
    "audit_toml_mcp_config",
    "audit_tool_catalog",
    "scan_mcp_tools",
    "scan_mcp_tools_with_stats",
]
