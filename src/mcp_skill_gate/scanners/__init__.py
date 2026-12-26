"""Modular MCP static scanner package and default scanner registry."""

from mcp_skill_gate.scanners.base import (
    IGNORED_DIRS,
    MAX_SOURCE_BYTES,
    TEST_FIXTURE_DIRS,
    MCPScanner,
    ScannerRegistry,
    ScanResult,
)
from mcp_skill_gate.scanners.go_mcp import GoMCPScanner
from mcp_skill_gate.scanners.json_config import JsonConfigMCPScanner, TomlConfigMCPScanner
from mcp_skill_gate.scanners.python_mcp import PythonMCPScanner
from mcp_skill_gate.scanners.rust_mcp import RustMCPScanner
from mcp_skill_gate.scanners.ts_mcp import TsJsMCPScanner

DEFAULT_MCP_SCANNER_REGISTRY = ScannerRegistry(
    (
        JsonConfigMCPScanner(),
        PythonMCPScanner(),
        TsJsMCPScanner(),
        GoMCPScanner(),
        RustMCPScanner(),
        TomlConfigMCPScanner(),
    )
)


def get_default_mcp_scanners() -> tuple[MCPScanner, ...]:
    """Return the built-in MCP static scanners in deterministic execution order."""
    return DEFAULT_MCP_SCANNER_REGISTRY.list_scanners()


__all__ = [
    "DEFAULT_MCP_SCANNER_REGISTRY",
    "IGNORED_DIRS",
    "MAX_SOURCE_BYTES",
    "MCPScanner",
    "ScanResult",
    "ScannerRegistry",
    "TEST_FIXTURE_DIRS",
    "get_default_mcp_scanners",
]
