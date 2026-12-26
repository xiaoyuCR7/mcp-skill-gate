"""JUnit XML formatters for Layer 0 lint, eval, and diff reports."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from mcp_skill_gate.diff import DiffReport
from mcp_skill_gate.evaluator import EvalReport
from mcp_skill_gate.models import Report, Severity, _effective_confidence
from mcp_skill_gate.reporters._common import _sanitize_xml
from mcp_skill_gate.rules import CONFIDENCE_RANK


def format_junit(
    report: Report,
    *,
    fail_on: str = "error",
    fail_on_confidence: str = "heuristic",
) -> str:
    """Export findings as JUnit XML for generic CI systems."""
    sev_rank = {Severity.INFO: 1, Severity.WARNING: 2, Severity.ERROR: 3}
    fail_thresh = {"info": 1, "warning": 2, "error": 3, "none": 999}.get(fail_on.lower(), 3)
    conf_thresh = CONFIDENCE_RANK.get(fail_on_confidence.lower(), 1)

    def _is_failing(f: Any) -> bool:
        if fail_thresh >= 999:
            return False
        return (
            sev_rank.get(f.severity, 0) >= fail_thresh
            and CONFIDENCE_RANK.get(_effective_confidence(f), 1) >= conf_thresh
        )

    failing_flags = [_is_failing(f) for f in report.findings]
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": "mcp-skill-gate-layer0",
            "tests": str(max(1, len(report.findings))),
            "failures": str(sum(1 for flag in failing_flags if flag)),
            "errors": "0",
            "time": f"{report.duration_ms / 1000.0:.4f}",
        },
    )
    if not report.findings:
        ET.SubElement(suite, "testcase", attrib={"classname": "layer0", "name": "static_audit"})
    else:
        name_counts: dict[str, int] = {}
        for finding, is_fail in zip(report.findings, failing_flags, strict=True):
            loc = f"{finding.path}:{finding.line}" if finding.line else finding.path
            base_name = f"{finding.rule_id}:{loc}"
            if finding.target:
                base_name = f"{base_name} ({finding.target})"
            count = name_counts.get(base_name, 0) + 1
            name_counts[base_name] = count
            tc_name = base_name if count == 1 else f"{base_name} #{count}"
            tc = ET.SubElement(
                suite,
                "testcase",
                attrib={
                    "classname": _sanitize_xml(finding.category),
                    "name": _sanitize_xml(tc_name),
                },
            )
            if is_fail:
                fail = ET.SubElement(
                    tc,
                    "failure",
                    attrib={
                        "type": _sanitize_xml(finding.rule_id),
                        "message": _sanitize_xml(finding.message),
                    },
                )
                fail.text = _sanitize_xml(finding.suggestion or finding.message)
    return ET.tostring(suite, encoding="unicode", xml_declaration=True)


def format_eval_junit(report: EvalReport) -> str:
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": _sanitize_xml(f"mcp-skill-gate:{report.suite_name}"),
            "tests": str(report.total_cases),
            "failures": str(report.failed_cases),
            "errors": "0",
            "time": f"{report.duration_ms / 1000.0:.4f}",
        },
    )
    for r in report.results:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": _sanitize_xml(report.suite_name),
                "name": _sanitize_xml(r.case.id),
            },
        )
        if not r.passed:
            fail = ET.SubElement(
                tc,
                "failure",
                attrib={
                    "type": "EVAL_FAILURE",
                    "message": _sanitize_xml("; ".join(r.failures)),
                },
            )
            fail.text = _sanitize_xml("\n".join(r.failures))
    return ET.tostring(suite, encoding="unicode", xml_declaration=True)


def format_diff_junit(report: DiffReport) -> str:
    failed = 1 if report.verdict == "REGRESSION" else 0
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": _sanitize_xml(f"mcp-skill-gate-diff-{report.kind}"),
            "tests": "1",
            "failures": str(failed),
            "errors": "0",
        },
    )
    tc = ET.SubElement(
        suite,
        "testcase",
        attrib={
            "classname": "diff",
            "name": _sanitize_xml(f"{report.baseline_label}_vs_{report.candidate_label}"),
        },
    )
    if failed:
        fail = ET.SubElement(
            tc,
            "failure",
            attrib={"type": "REGRESSION", "message": _sanitize_xml("; ".join(report.reasons))},
        )
        fail.text = _sanitize_xml("\n".join(report.reasons))
    return ET.tostring(suite, encoding="unicode", xml_declaration=True)
