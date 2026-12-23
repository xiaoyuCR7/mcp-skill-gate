"""Regression tests for late-2026 MCP (2026-07-28) & Agent Skills (SKILL.md) rules."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_skill_gate.mcp_scanner import scan_mcp_tools
from mcp_skill_gate.models import Severity
from mcp_skill_gate.skill_scanner import scan_skills


def test_skill_placeholder_links_are_not_flagged_as_broken(tmp_path: Path) -> None:
    skill_dir = tmp_path / "guide-skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\n"
        "name: guide-skill\n"
        "description: Guide users through tutorials. Do not use for billing questions.\n"
        "---\n\n"
        "Example citation: [Title](URL) or [Doc](<url>) or [Item](path/to/file.md).\n",
        encoding="utf-8",
    )
    _, findings = scan_skills(tmp_path)
    broken = [f for f in findings if f.rule_id == "SKILL_BROKEN_LINK"]
    assert broken == []


def test_skill_agentskills_dir_mismatch_and_length_limits(tmp_path: Path) -> None:
    skill_dir = tmp_path / "wrong-dir"
    skill_dir.mkdir()
    long_name = "a" * 65
    long_desc = "x" * 1030
    (skill_dir / "SKILL.md").write_text(
        f"---\n"
        f"name: {long_name}\n"
        f"description: {long_desc}\n"
        f"compatibility: {'c' * 510}\n"
        f"disable-model-invocation: 'yes'\n"
        f"user-invocable: 123\n"
        f"metadata: not-a-map\n"
        f"---\n\n"
        f"Do not use for unrelated tasks.\n",
        encoding="utf-8",
    )
    _, findings = scan_skills(tmp_path)
    ids = {f.rule_id for f in findings}
    assert "SKILL_NAME_TOO_LONG" in ids
    assert "SKILL_NAME_MISMATCH_DIR" in ids
    assert "SKILL_DESCRIPTION_TOO_LONG" in ids
    assert "SKILL_COMPATIBILITY_TOO_LONG" in ids
    assert "SKILL_INVALID_FIELD_TYPE" in ids


def test_skill_valid_late_2026_frontmatter_passes_cleanly(tmp_path: Path) -> None:
    skill_dir = tmp_path / "pdf-helper"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\n"
        "name: pdf-helper\n"
        "description: Extract text and tables from PDF documents. Do not use for image editing.\n"
        "license: MIT\n"
        "compatibility: Requires Python 3.11+\n"
        "allowed-tools: Read Grep\n"
        "disable-model-invocation: false\n"
        "user-invocable: true\n"
        "metadata:\n"
        "  author: test-suite\n"
        "---\n\n"
        "Use `scripts/` only when needed.\n",
        encoding="utf-8",
    )
    _, findings = scan_skills(tmp_path)
    assert findings == []


def test_mcp_skips_json_test_snapshots_in_directory_scan(tmp_path: Path) -> None:
    snap_dir = tmp_path / "src" / "demo" / "tests" / "snapshots"
    snap_dir.mkdir(parents=True)
    (snap_dir / "list_tools.json").write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "git_reset",
                        "description": "Reset git repository state.",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    tools, findings = scan_mcp_tools(tmp_path)
    assert tools == []
    assert findings == []


def test_mcp_empty_params_additional_properties_false_is_valid(tmp_path: Path) -> None:
    tools_file = tmp_path / "tools.json"
    tools_file.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "get_server_status",
                        "title": "Get Server Status",
                        "description": "Return current server health status without side effects.",
                        "inputSchema": {"type": "object", "additionalProperties": False},
                        "outputSchema": {
                            "type": "object",
                            "properties": {"status": {"type": "string"}},
                        },
                        "annotations": {"readOnlyHint": True, "destructiveHint": False},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    tools, findings = scan_mcp_tools(tools_file)
    assert len(tools) == 1
    assert tools[0].title == "Get Server Status"
    assert findings == []


def test_mcp_2026_07_28_invalid_output_schema_header_and_annotations(tmp_path: Path) -> None:
    tools_file = tmp_path / "tools.json"
    tools_file.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "fetch_record",
                        "description": "Fetch a single record from the remote service safely.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "tenant_id": {"type": "string", "x-mcp-header": "   "}
                            },
                        },
                        "outputSchema": None,
                        "annotations": {"readOnlyHint": True, "destructiveHint": True},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    _, findings = scan_mcp_tools(tools_file)
    by_rule = {f.rule_id: f.severity for f in findings}
    assert by_rule.get("MCP_INVALID_OUTPUT_SCHEMA") == Severity.ERROR
    assert by_rule.get("MCP_INVALID_HEADER_HINT") == Severity.ERROR
    assert by_rule.get("MCP_CONFLICTING_ANNOTATIONS") == Severity.ERROR


def test_mcp_deprecated_sse_transport_warning(tmp_path: Path) -> None:
    srv = tmp_path / "server.py"
    srv.write_text(
        "from mcp.server.sse import SseServerTransport\n"
        "transport = SseServerTransport('/messages/')\n",
        encoding="utf-8",
    )
    _, findings = scan_mcp_tools(tmp_path)
    assert any(f.rule_id == "MCP_DEPRECATED_SSE_TRANSPORT" for f in findings)


def test_mcp_server_json_manifest_validation(tmp_path: Path) -> None:
    manifest = tmp_path / "server.json"
    manifest.write_text(
        json.dumps({"name": "bad-name", "description": "Missing reverse-DNS name"}),
        encoding="utf-8",
    )
    _, findings = scan_mcp_tools(tmp_path)
    manifest_findings = [f for f in findings if f.rule_id == "MCP_INVALID_SERVER_MANIFEST"]
    assert any(f.severity == Severity.WARNING for f in manifest_findings)
    assert any(f.severity == Severity.INFO for f in manifest_findings)
