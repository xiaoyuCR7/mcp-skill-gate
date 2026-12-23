"""Tests for baseline vs candidate regression diff gate."""

from __future__ import annotations

from pathlib import Path

import pytest

from skill_eval_gate.diff import (
    diff_eval_reports,
    diff_lint_reports,
    diff_report_files,
    diff_reports,
)


def _eval_doc(cases: list[dict], total_cost: float, total_steps: int = 2, total_tokens: int = 100):
    return {
        "kind": "eval",
        "summary": {
            "total_steps": total_steps,
            "total_tokens": total_tokens,
            "total_cost_usd": total_cost,
            "trigger_f1": 1.0,
        },
        "cases": cases,
    }


def test_eval_diff_detects_regression_routing_change_and_arg_mutation() -> None:
    base = _eval_doc(
        [
            {
                "id": "c1",
                "passed": True,
                "actual_skill": "pdf-editor",
                "actual_tools": [{"name": "lookup", "args": {"id": "1"}}],
            },
            {
                "id": "c2",
                "passed": False,
                "actual_skill": None,
                "actual_tools": [],
            },
        ],
        total_cost=0.001,
        total_steps=2,
        total_tokens=100,
    )
    cand = _eval_doc(
        [
            {
                "id": "c1",
                "passed": False,
                "actual_skill": "pdf-toolkit",
                "actual_tools": [{"name": "lookup", "args": {"id": "2"}}],
            },
            {
                "id": "c2",
                "passed": True,
                "actual_skill": "invoice-extractor",
                "actual_tools": [],
            },
        ],
        total_cost=0.0015,
        total_steps=4,
        total_tokens=180,
    )
    report = diff_eval_reports(base, cand, max_cost_delta_pct=20.0)
    assert report.verdict == "REGRESSION"
    assert report.should_fail(fail_on_regression=True) is True
    assert report.new_failures == ["c1"]
    assert report.new_passes == ["c2"]
    assert len(report.routing_changes) == 2
    assert len(report.arg_mutations) == 1
    assert report.deltas["cost_usd"]["delta_pct"] == 50.0
    assert any("Cost delta +50.0%" in r for r in report.reasons)


def test_eval_diff_passes_when_no_failures_and_under_cost_threshold() -> None:
    base = _eval_doc(
        [{"id": "c1", "passed": True, "actual_skill": "s1", "actual_tools": []}],
        total_cost=0.01,
    )
    cand = _eval_doc(
        [{"id": "c1", "passed": True, "actual_skill": "s1", "actual_tools": []}],
        total_cost=0.011,
    )
    report = diff_eval_reports(base, cand, max_cost_delta_pct=15.0)
    assert report.verdict == "PASS"
    assert report.should_fail(fail_on_regression=True) is False


def test_lint_diff_detects_new_errors_and_fixes() -> None:
    base = {
        "layer": 0,
        "summary": {"errors": 1, "warnings": 0, "collisions": 0},
        "findings": [
            {"severity": "error", "rule_id": "OLD_ERR", "path": "a/SKILL.md"},
        ],
    }
    cand = {
        "layer": 0,
        "summary": {"errors": 1, "warnings": 1, "collisions": 0},
        "findings": [
            {"severity": "error", "rule_id": "NEW_ERR", "path": "b/SKILL.md"},
            {"severity": "warning", "rule_id": "NEW_WARN", "path": "c/SKILL.md"},
        ],
    }
    report = diff_lint_reports(base, cand)
    assert report.verdict == "REGRESSION"
    assert len(report.new_failures) == 1
    assert len(report.new_passes) == 1


def test_diff_reports_rejects_mismatched_types() -> None:
    with pytest.raises(ValueError, match="mismatched"):
        diff_reports({"kind": "eval", "cases": []}, {"layer": 0, "findings": []})


def test_diff_report_files_bundled_example() -> None:
    eval_dir = Path(__file__).resolve().parents[1] / "examples" / "eval_suite"
    report = diff_report_files(
        eval_dir / "baseline.json",
        eval_dir / "candidate.json",
        max_cost_delta_pct=20.0,
    )
    assert report.verdict == "REGRESSION"
    assert report.new_failures == ["pdf-merge-positive"]
    assert report.deltas["cost_usd"]["delta_pct"] > 20.0


def test_diff_report_files_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        diff_report_files(tmp_path / "missing_a.json", tmp_path / "missing_b.json")
