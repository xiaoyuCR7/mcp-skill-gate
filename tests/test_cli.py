"""Unit tests for CLI entrypoint and exit codes."""

import json
from pathlib import Path

from mcp_skill_gate.cli import main


def test_cli_lint_missing_path_returns_2(tmp_path: Path) -> None:
    code = main(["lint", str(tmp_path / "does_not_exist")])
    assert code == 2


def test_cli_lint_demo_fixtures_exit_1_and_outputs(tmp_path: Path, capsys) -> None:
    html_path = tmp_path / "report.html"
    sarif_path = tmp_path / "results.sarif"

    code = main(
        ["lint", "examples/demo_skills", "--json", "--html", str(html_path), "--no-color"]
    )
    assert code == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["summary"]["errors"] >= 1
    assert payload["summary"]["collisions"] >= 1
    assert html_path.is_file()
    assert "mcp-skill-gate" in html_path.read_text(encoding="utf-8")

    code_sarif = main(
        [
            "lint",
            "examples/demo_skills",
            "--sarif",
            "--output",
            str(sarif_path),
            "--fail-on",
            "none",
        ]
    )
    assert code_sarif == 0
    assert json.loads(sarif_path.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_cli_lint_clean_dir_returns_0(tmp_path: Path) -> None:
    skill_dir = tmp_path / "clean-skill"
    ref_dir = skill_dir / "references"
    ref_dir.mkdir(parents=True)
    (ref_dir / "schema.md").write_text("# Schema\n", encoding="utf-8")
    (skill_dir / "SKILL.md").write_text(
        "---\nname: clean-skill\n"
        "description: Extract structured dates from calendar invites. "
        "Do not use for email drafting or PDF editing.\n---\n"
        "See [schema](references/schema.md).\n",
        encoding="utf-8",
    )
    assert main(["lint", str(skill_dir), "--fail-on", "warning", "--no-color"]) == 0
