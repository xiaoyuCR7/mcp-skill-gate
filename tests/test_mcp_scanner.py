"""Unit tests for mcp_scanner."""

import json
from pathlib import Path

from skill_eval_gate.mcp_scanner import scan_mcp_tools


def test_scan_json_manifest_issues(tmp_path: Path) -> None:
    manifest = {
        "tools": [
            {
                "name": "delete_user",
                "description": "Delete a user permanently.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"user_id": {}},
                },
            },
            {
                "name": "delete_user",
                "description": "",
                "inputSchema": None,
            },
            {
                "name": "BadName",
                "description": "Hi",
                "inputSchema": {"type": "object", "additionalProperties": True, "properties": {}},
            },
        ]
    }
    (tmp_path / "tools.json").write_text(json.dumps(manifest), encoding="utf-8")

    tools, findings = scan_mcp_tools(tmp_path)
    assert len(tools) == 3
    rule_ids = {f.rule_id for f in findings}
    assert "MCP_RISKY_TOOL_NO_GUARDRAIL" in rule_ids
    assert "MCP_UNTYPED_SCHEMA" in rule_ids
    assert "MCP_DUPLICATE_TOOL_NAME" in rule_ids
    assert "MCP_MISSING_DESCRIPTION" in rule_ids
    assert "MCP_MISSING_SCHEMA" in rule_ids
    assert "MCP_INVALID_NAME" in rule_ids
    assert "MCP_SHORT_DESCRIPTION" in rule_ids


def test_scan_python_ast_decorator(tmp_path: Path) -> None:
    src = '''
@mcp.tool()
def purge_cache(cache_key, dry_run: bool = True) -> dict:
    """Purge cache entries matching key. Defaults to dry_run preview mode."""
    return {}

@mcp.tool()
def drop_table(table_name: str) -> None:
    """Drop database table immediately."""
    return None
'''
    (tmp_path / "server.py").write_text(src, encoding="utf-8")

    tools, findings = scan_mcp_tools(tmp_path)
    assert [t.name for t in tools] == ["purge_cache", "drop_table"]
    rule_ids = {f.rule_id for f in findings}
    assert "MCP_UNTYPED_SCHEMA" in rule_ids
    assert "MCP_RISKY_TOOL_NO_GUARDRAIL" in rule_ids
    # purge_cache has dry_run guardrail so only drop_table should trigger risky rule
    risky_targets = [f.target for f in findings if f.rule_id == "MCP_RISKY_TOOL_NO_GUARDRAIL"]
    assert risky_targets == ["drop_table"]


def test_scan_malformed_mcp_json_reports_error(tmp_path: Path) -> None:
    (tmp_path / "mcp_tools.json").write_text("{not valid json", encoding="utf-8")
    _, findings = scan_mcp_tools(tmp_path)
    assert any(f.rule_id == "MCP_INVALID_JSON" for f in findings)
