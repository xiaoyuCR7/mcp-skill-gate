"""Unit tests for terminal, JSON, SARIF, JUnit, and HTML reporters."""

import json
import xml.etree.ElementTree as ET

from skill_eval_gate.models import Collision, Finding, Report, Severity
from skill_eval_gate.reporters import (
    format_html,
    format_json,
    format_junit,
    format_sarif,
    format_terminal,
)


def _sample_report() -> Report:
    return Report(
        target="examples/demo_skills",
        findings=[
            Finding(
                rule_id="SKILL_BROKEN_LINK",
                severity=Severity.ERROR,
                category="skill",
                message="Broken relative link `missing.md`.",
                path="pdf_editor/SKILL.md",
                line=10,
                suggestion="Fix the path.",
            ),
            Finding(
                rule_id="SKILL_MISSING_BOUNDARIES",
                severity=Severity.INFO,
                category="skill",
                message="Add boundary rules.",
                path="pdf_toolkit/SKILL.md",
            ),
        ],
        collisions=[
            Collision(
                kind="skill-skill",
                left_name="pdf-editor",
                right_name="pdf-toolkit",
                left_path="pdf_editor/SKILL.md",
                right_path="pdf_toolkit/SKILL.md",
                jaccard=0.55,
                tfidf_cosine=0.68,
                shared_tokens=["documents", "edit", "merge", "pdf"],
                severity=Severity.ERROR,
            )
        ],
        duration_ms=12.5,
    )


def test_format_terminal_no_color() -> None:
    out = format_terminal(_sample_report(), color=False)
    assert "FAIL" in out
    assert "SKILL_BROKEN_LINK" in out
    assert "pdf-editor <-> pdf-toolkit" in out
    assert "\033[" not in out


def test_format_json_and_sarif() -> None:
    report = _sample_report()
    parsed = json.loads(format_json(report))
    assert parsed["summary"]["errors"] == 1
    assert parsed["summary"]["collisions"] == 1

    sarif = json.loads(format_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2


def test_format_junit_and_html() -> None:
    report = _sample_report()
    root = ET.fromstring(format_junit(report))
    assert root.tag == "testsuite"
    assert root.attrib["failures"] == "1"

    html_out = format_html(report)
    assert "<!doctype html>" in html_out
    assert "<svg" in html_out
    assert "SKILL_BROKEN_LINK" in html_out
    assert "<script" not in html_out
