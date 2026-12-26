"""Compatibility facade for the TypeScript/JavaScript MCP static scanner."""

from mcp_skill_gate.scanners.ts_mcp import (
    MAX_TS_FILE_BYTES,
    TS_IGNORED_DIRS,
    TS_JS_EXTENSIONS,
    TS_TEST_DIRS,
    extract_ts_tools,
    iter_ts_js_files,
    scan_ts_js_mcp_files,
)

__all__ = [
    "MAX_TS_FILE_BYTES",
    "TS_IGNORED_DIRS",
    "TS_JS_EXTENSIONS",
    "TS_TEST_DIRS",
    "extract_ts_tools",
    "iter_ts_js_files",
    "scan_ts_js_mcp_files",
]
