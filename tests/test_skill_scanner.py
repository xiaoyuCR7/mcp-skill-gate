"""Unit tests for skill_scanner."""

from pathlib import Path

from mcp_skill_gate.models import Severity
from mcp_skill_gate.skill_scanner import parse_frontmatter, scan_skills


def test_parse_frontmatter_valid() -> None:
    text = "---\nname: my-skill\ndescription: Does useful specific work on CSV files.\n---\nBody\n"
    data, body, err = parse_frontmatter(text)
    assert err is None
    assert data == {"name": "my-skill", "description": "Does useful specific work on CSV files."}
    assert body.strip() == "Body"


def test_scan_empty_dir(tmp_path: Path) -> None:
    skills, findings = scan_skills(tmp_path)
    assert skills == []
    assert findings == []


def test_scan_missing_frontmatter_and_invalid_yaml(tmp_path: Path) -> None:
    missing_dir = tmp_path / "missing"
    missing_dir.mkdir()
    (missing_dir / "SKILL.md").write_text("# No frontmatter here\n", encoding="utf-8")

    invalid_dir = tmp_path / "invalid"
    invalid_dir.mkdir()
    (invalid_dir / "SKILL.md").write_text("---\nname: [unclosed\n---\nBody\n", encoding="utf-8")

    _, findings = scan_skills(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "SKILL_MISSING_FRONTMATTER" in rule_ids
    assert "SKILL_INVALID_YAML" in rule_ids


def test_scan_non_utf8_file(tmp_path: Path) -> None:
    skill_dir = tmp_path / "bad_enc"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_bytes(b"\xff\xfe\x00\x00")

    skills, findings = scan_skills(tmp_path)
    assert skills == []
    assert len(findings) == 1
    assert findings[0].rule_id == "SKILL_ENCODING"
    assert findings[0].severity == Severity.ERROR


def test_scan_oversized_and_broken_link_and_duplicate_name(tmp_path: Path) -> None:
    d1 = tmp_path / "one"
    d1.mkdir()
    big_body = "\n".join(f"Line {i}" for i in range(520))
    (d1 / "SKILL.md").write_text(
        "---\nname: dup-skill\n"
        "description: Extract metadata from invoices. Do not use for PDF editing.\n---\n"
        f"{big_body}\nSee [missing](refs/nope.md) and [ok](https://example.com).\n",
        encoding="utf-8",
    )

    d2 = tmp_path / "two"
    d2.mkdir()
    (d2 / "SKILL.md").write_text(
        "---\nname: dup-skill\n"
        "description: Extract metadata from invoices. Do not use for spreadsheets.\n---\nBody\n",
        encoding="utf-8",
    )

    skills, findings = scan_skills(tmp_path)
    assert len(skills) == 2
    rule_ids = {f.rule_id for f in findings}
    assert "SKILL_OVERSIZED" in rule_ids
    assert "SKILL_BROKEN_LINK" in rule_ids
    assert "SKILL_DUPLICATE_NAME" in rule_ids


def test_clean_skill_passes_with_zero_findings(tmp_path: Path) -> None:
    skill_dir = tmp_path / "clean-csv-parser"
    ref_dir = skill_dir / "references"
    ref_dir.mkdir(parents=True)
    (ref_dir / "guide.md").write_text("# Guide\n", encoding="utf-8")
    (skill_dir / "SKILL.md").write_text(
        "---\nname: clean-csv-parser\n"
        "description: Parse delimited CSV files into validated JSON rows. "
        "Do not use for Excel workbooks or PDFs.\n---\n"
        "Read [guide](references/guide.md) before parsing.\n",
        encoding="utf-8",
    )

    skills, findings = scan_skills(skill_dir)
    assert len(skills) == 1
    assert findings == []
