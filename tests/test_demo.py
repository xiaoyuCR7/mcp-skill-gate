"""Unit tests for built-in zero-API-key demo."""

import json

from skill_eval_gate.cli import main
from skill_eval_gate.demo import run_demo


def test_run_demo_detects_collisions_and_findings() -> None:
    report = run_demo()
    assert len(report.skills) == 4
    assert len(report.tools) == 5
    assert report.error_count >= 1
    assert len(report.collisions) >= 1


def test_cli_demo_json_exit_0(capsys) -> None:
    code = main(["demo", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["skills_scanned"] == 4
    assert payload["summary"]["tools_scanned"] == 5
