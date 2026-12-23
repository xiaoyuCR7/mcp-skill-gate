"""Tests for .mcp-skill-gate.yaml config, server scoping, and baseline suppression."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_skill_gate.cli import main
from mcp_skill_gate.config import (
    ConfigError,
    finding_fingerprint,
    load_baseline,
    load_config,
    path_is_ignored,
    resolve_server_scope,
    write_baseline,
)
from mcp_skill_gate.models import Finding, Severity
from mcp_skill_gate.runner import run_layer0_audit


def test_load_config_and_auto_discovery(tmp_path: Path) -> None:
    cfg_file = tmp_path / ".mcp-skill-gate.yaml"
    cfg_file.write_text(
        """
ignore_rules:
  - SKILL_MISSING_BOUNDARIES
ignore_paths:
  - "vendor/**"
  - "*.generated.json"
severity_overrides:
  MCP_SHORT_DESCRIPTION: info
collision_threshold:
  moderate_jaccard: 0.4
  high_jaccard: 0.7
cross_server_collisions: false
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.ignore_rules == {"SKILL_MISSING_BOUNDARIES"}
    assert cfg.severity_overrides["MCP_SHORT_DESCRIPTION"] == Severity.INFO
    assert cfg.moderate_jaccard == 0.4
    assert cfg.high_jaccard == 0.7
    assert cfg.cross_server_collisions is False

    assert path_is_ignored("vendor/pkg/server.py", cfg.ignore_paths) is True
    assert path_is_ignored("src/tools.generated.json", cfg.ignore_paths) is True
    assert path_is_ignored("src/server.py", cfg.ignore_paths) is False


def test_invalid_config_raises_config_error(tmp_path: Path) -> None:
    bad = tmp_path / ".mcp-skill-gate.yaml"
    bad.write_text("severity_overrides:\n  RULE_A: fatal\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid severity"):
        load_config(bad)


def test_config_auto_applies_in_lint(tmp_path: Path) -> None:
    skill_dir = tmp_path / "my-skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\nname: my-skill\ndescription: Short desc.\n---\nBody\n",
        encoding="utf-8",
    )
    # Without config, SKILL_MISSING_BOUNDARIES is emitted.
    report_before = run_layer0_audit(tmp_path)
    assert any(f.rule_id == "SKILL_MISSING_BOUNDARIES" for f in report_before.findings)

    # With .mcp-skill-gate.yaml auto-discovered at scan root, rule is suppressed.
    (tmp_path / ".mcp-skill-gate.yaml").write_text(
        "ignore_rules:\n  - SKILL_MISSING_BOUNDARIES\n",
        encoding="utf-8",
    )
    report_after = run_layer0_audit(tmp_path)
    assert not any(f.rule_id == "SKILL_MISSING_BOUNDARIES" for f in report_after.findings)


def test_baseline_fingerprint_is_line_number_independent(tmp_path: Path) -> None:
    f1 = Finding(
        rule_id="MCP_SHORT_DESCRIPTION",
        severity=Severity.WARNING,
        category="mcp",
        message="Too short",
        path="server.py",
        line=12,
        target="greet",
    )
    f2 = Finding(
        rule_id="MCP_SHORT_DESCRIPTION",
        severity=Severity.WARNING,
        category="mcp",
        message="Too short",
        path="server.py",
        line=48,
        target="greet",
    )
    assert finding_fingerprint(f1) == finding_fingerprint(f2)

    skill_dir = tmp_path / "alpha"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\nname: alpha\n---\nMissing description.\n",
        encoding="utf-8",
    )
    bl_path = tmp_path / "baseline.json"
    assert main(["lint", str(tmp_path), "--write-baseline", str(bl_path)]) == 0
    assert bl_path.is_file()
    fps = load_baseline(bl_path)
    assert len(fps) >= 1

    # Re-run with baseline passes with exit 0.
    assert main(["lint", str(tmp_path), "--baseline", str(bl_path), "--fail-on", "error"]) == 0

    # Adding a brand-new broken skill fails with exit 1 and reports only the new error.
    beta = tmp_path / "beta"
    beta.mkdir()
    (beta / "SKILL.md").write_text(
        "---\nname: beta\n---\nAnother missing description.\n",
        encoding="utf-8",
    )
    report = run_layer0_audit(tmp_path, baseline_path=bl_path)
    assert report.suppressed_count >= 1
    assert any(
        f.path == "beta/SKILL.md" and f.rule_id == "SKILL_MISSING_DESCRIPTION"
        for f in report.findings
    )
    assert not any(f.path == "alpha/SKILL.md" for f in report.findings)
    assert main(["lint", str(tmp_path), "--baseline", str(bl_path), "--fail-on", "error"]) == 1


def test_server_scope_ignores_container_pyproject_and_separates_examples(tmp_path: Path) -> None:
    examples = tmp_path / "examples"
    snippets = examples / "snippets"
    snippets.mkdir(parents=True)
    # A container pyproject.toml at examples/snippets/ must NOT merge unrelated snippets.
    (snippets / "pyproject.toml").write_text("[project]\nname = 'snippets'\n", encoding="utf-8")
    (snippets / "a.py").write_text(
        '@mcp.tool()\ndef get_weather(city: str) -> str:\n'
        '    """Fetch weather forecast for a city."""\n    return city\n',
        encoding="utf-8",
    )
    (snippets / "b.py").write_text(
        '@mcp.tool()\ndef get_weather(city: str) -> str:\n'
        '    """Fetch weather forecast for a city."""\n    return city\n',
        encoding="utf-8",
    )

    assert resolve_server_scope("snippets/a.py", examples, kind="tool") == "snippets/a.py"
    assert resolve_server_scope("snippets/b.py", examples, kind="tool") == "snippets/b.py"

    # Default scoped scan should report 0 duplicate-tool errors and 0 collisions.
    scoped = run_layer0_audit(examples)
    assert not any(f.rule_id == "MCP_DUPLICATE_TOOL_NAME" for f in scoped.findings)
    assert scoped.collisions == []

    # Opt-in --cross-server-collisions should catch both the duplicate and collision.
    cross = run_layer0_audit(examples, cross_server_collisions=True)
    assert any(f.rule_id == "MCP_DUPLICATE_TOOL_NAME" for f in cross.findings)
    assert len(cross.collisions) == 1


def test_write_baseline_schema_is_clean_json(tmp_path: Path) -> None:
    bl_path = tmp_path / "bl.json"
    report = run_layer0_audit(Path(__file__).resolve().parents[1] / "examples" / "demo_skills")
    write_baseline(bl_path, report)
    data = json.loads(bl_path.read_text(encoding="utf-8"))
    assert data["tool"] == "mcp-skill-gate"
    assert data["version"] == 1
    assert len(data["fingerprints"]) == len(data["entries"])
