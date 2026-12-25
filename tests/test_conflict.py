"""Unit tests for conflict detector."""

from mcp_skill_gate.conflict import detect_collisions, jaccard_similarity, tokenize
from mcp_skill_gate.models import Severity, SkillSpec, ToolSpec


def test_tokenize_and_jaccard() -> None:
    tokens_a = set(tokenize("merge_pdfDocuments and edit reports"))
    tokens_b = set(tokenize("edit and merge pdf documents"))
    assert "pdf" in tokens_a
    assert jaccard_similarity(tokens_a, tokens_b) > 0.6


def test_detect_skill_and_tool_collisions() -> None:
    skills = [
        SkillSpec(
            name="pdf-editor",
            description="Merge, split, edit, and annotate PDF documents and reports.",
            path="a/SKILL.md",
            body="",
        ),
        SkillSpec(
            name="pdf-toolkit",
            description="Edit, merge, split, and extract PDF documents and reports.",
            path="b/SKILL.md",
            body="",
        ),
        SkillSpec(
            name="weather-check",
            description="Retrieve hourly precipitation forecast and wind speed by city.",
            path="c/SKILL.md",
            body="",
        ),
    ]
    tools = [
        ToolSpec(
            name="merge_pdf_reports",
            description="Merge and edit PDF documents into one report.",
            input_schema={},
            path="tools.json",
        )
    ]

    collisions, findings = detect_collisions(skills, tools)
    assert len(collisions) >= 1
    assert any(c.left_name == "pdf-editor" and c.right_name == "pdf-toolkit" for c in collisions)
    assert not any("weather-check" in (c.left_name, c.right_name) for c in collisions)
    assert any(
        f.rule_id == "COLLISION_HIGH" and f.severity == Severity.WARNING for f in findings
    )
