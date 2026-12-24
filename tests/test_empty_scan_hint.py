"""Tests for clear messaging when lint finds nothing to check."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_skill_gate.cli import main
from mcp_skill_gate.installed import installed_search_locations


def test_installed_empty_scan_explains_searched_locations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    project = tmp_path / "project"
    home.mkdir()
    project.mkdir()
    monkeypatch.chdir(project)

    code = main(["lint", "--installed", "--home", str(home), "--no-color"])
    out, err = capsys.readouterr()

    assert code == 0
    assert "nothing was checked" in out
    assert "No static issues detected." not in out
    assert "no installed Agent Skills or MCP client configs were found" in err
    assert "~/.claude/skills/" in err
    assert "./.mcp.json" in err


def test_path_empty_scan_hints_without_failing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["lint", str(tmp_path), "--no-color"])
    out, err = capsys.readouterr()

    assert code == 0
    assert "nothing was checked" in out
    assert "no SKILL.md files or MCP tool definitions were found" in err


def test_non_empty_scan_has_no_hint(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    skill_dir = tmp_path / "good-skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\nname: good-skill\ndescription: Extract invoice totals from PDF files. "
        "Use when the user asks for invoice data. Do not use for contracts.\n---\n\n# Body\n",
        encoding="utf-8",
    )
    main(["lint", str(tmp_path), "--no-color"])
    _, err = capsys.readouterr()
    assert "Note:" not in err


def test_installed_search_locations_cover_project_and_home() -> None:
    labels = installed_search_locations()
    assert any(label.startswith("./") for label in labels)
    assert any(label.startswith("~/") for label in labels)
