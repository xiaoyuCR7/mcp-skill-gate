"""Tests for per-rule confidence tiers."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_skill_gate.cli import main
from mcp_skill_gate.rules import (
    _HEURISTIC_RULES,
    _MEDIUM_CONFIDENCE_RULES,
    CONFIDENCE_LEVELS,
    RULES,
    list_rules,
    render_rules_markdown,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_every_rule_has_valid_confidence() -> None:
    for rule in RULES.values():
        assert rule.confidence in CONFIDENCE_LEVELS, rule.rule_id


def test_confidence_tier_sets_only_reference_registered_rules() -> None:
    assert not (_HEURISTIC_RULES - set(RULES))
    assert not (_MEDIUM_CONFIDENCE_RULES - set(RULES))
    assert not (_HEURISTIC_RULES & _MEDIUM_CONFIDENCE_RULES)


def test_expected_tiers_for_representative_rules() -> None:
    assert RULES["SKILL_MISSING_NAME"].confidence == "high"
    assert RULES["SEC_HIDDEN_UNICODE"].confidence == "high"
    assert RULES["MCP_UNTYPED_SCHEMA"].confidence == "medium"
    assert RULES["SEC_TOOL_POISONING"].confidence == "heuristic"
    assert RULES["COLLISION_MODERATE"].confidence == "heuristic"


def test_list_rules_filters_by_confidence() -> None:
    heuristic = list_rules(confidence="heuristic")
    assert heuristic
    assert all(r.confidence == "heuristic" for r in heuristic)
    assert len(list_rules(confidence="high")) + len(list_rules(confidence="medium")) + len(
        heuristic
    ) == len(RULES)


def test_rules_cli_confidence_filter_and_json(capsys) -> None:
    assert main(["rules", "--confidence", "heuristic", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "SEC_TOOL_POISONING" in out
    assert "(confidence: heuristic)" in out
    assert "SKILL_MISSING_NAME" not in out

    assert main(["rules", "--format", "json", "--rule", "SEC_TOOL_POISONING"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["confidence"] == "heuristic"


def test_sarif_rules_carry_precision(tmp_path: Path, capsys) -> None:
    skill_dir = tmp_path / "bad"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text("no frontmatter here\n", encoding="utf-8")
    main(["lint", str(tmp_path), "--format", "sarif", "--no-color"])
    sarif = json.loads(capsys.readouterr().out)
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert rules
    for rule in rules:
        assert rule["properties"]["precision"] in {"high", "medium", "low"}


def test_docs_rules_md_is_up_to_date() -> None:
    rules_md = (REPO_ROOT / "docs" / "RULES.md").read_text(encoding="utf-8")
    assert rules_md.rstrip("\n") == render_rules_markdown().rstrip("\n"), (
        "docs/RULES.md is stale; regenerate with "
        "`mcp-skill-gate rules --format markdown > docs/RULES.md`"
    )
