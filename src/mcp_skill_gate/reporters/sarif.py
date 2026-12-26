"""SARIF 2.1.0 formatters for Layer 0 lint, eval, and diff reports."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from mcp_skill_gate._version import __version__
from mcp_skill_gate.config import finding_fingerprint
from mcp_skill_gate.diff import DiffReport
from mcp_skill_gate.evaluator import EvalReport
from mcp_skill_gate.models import Report, Severity
from mcp_skill_gate.reporters._common import _sanitize_utf8, _sarif_uri
from mcp_skill_gate.rules import SARIF_PRECISION, get_rule, rule_help_uri


def format_sarif(report: Report) -> str:
    """Export findings as SARIF 2.1.0 JSON for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    level_map = {
        Severity.ERROR: "error",
        Severity.WARNING: "warning",
        Severity.INFO: "note",
    }

    for finding in report.findings:
        if finding.rule_id not in rules_map:
            rule_def = get_rule(finding.rule_id)
            default_sev = rule_def.default_severity if rule_def is not None else finding.severity
            rule_entry: dict[str, Any] = {
                "id": finding.rule_id,
                "shortDescription": {
                    "text": (
                        rule_def.title if rule_def else finding.rule_id.replace("_", " ").title()
                    )
                },
                "defaultConfiguration": {"level": level_map[default_sev]},
            }
            if rule_def is not None:
                rule_entry["fullDescription"] = {"text": rule_def.description}
                rule_entry["helpUri"] = rule_help_uri(finding.rule_id)
                rule_entry["properties"] = {
                    "precision": SARIF_PRECISION.get(rule_def.confidence, "medium"),
                    "confidence": rule_def.confidence,
                    "tags": [rule_def.category],
                }
            rules_map[finding.rule_id] = rule_entry
        region = (
            {"startLine": finding.line} if finding.line and finding.line >= 1 else {"startLine": 1}
        )
        msg_text = (
            f"{finding.message} Fix: {finding.suggestion}"
            if finding.suggestion
            else finding.message
        )
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level_map[finding.severity],
                "message": {"text": msg_text},
                "partialFingerprints": {
                    "primaryLocationLineHash": finding_fingerprint(finding),
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _sarif_uri(finding.path)},
                            "region": region,
                        }
                    }
                ],
            }
        )

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-skill-gate",
                        "version": __version__,
                        "informationUri": "https://github.com/xiaoyuCR7/mcp-skill-gate",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_eval_sarif(report: EvalReport) -> str:
    artifact_uri = _sarif_uri(report.suite_path or report.suite_name)
    results = []
    for r in report.results:
        if r.passed:
            continue
        fp = hashlib.sha256(
            _sanitize_utf8(f"EVAL_CASE_FAILED|{report.suite_name}|{r.case.id}").encode()
        ).hexdigest()[:24]
        results.append(
            {
                "ruleId": "EVAL_CASE_FAILED",
                "level": "error",
                "message": {"text": f"Case '{r.case.id}' failed: {'; '.join(r.failures)}"},
                "partialFingerprints": {"primaryLocationLineHash": fp},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-skill-gate",
                        "version": __version__,
                        "informationUri": "https://github.com/xiaoyuCR7/mcp-skill-gate",
                        "rules": [
                            {
                                "id": "EVAL_CASE_FAILED",
                                "shortDescription": {"text": "Eval case assertion failed"},
                                "defaultConfiguration": {"level": "error"},
                            }
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_diff_sarif(report: DiffReport) -> str:
    rule_id = "LINT_REGRESSION" if report.kind == "lint" else "EVAL_REGRESSION"
    results = []
    if report.verdict == "REGRESSION":
        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": "; ".join(report.reasons)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _sarif_uri(report.candidate_label)},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-skill-gate",
                        "version": __version__,
                        "informationUri": "https://github.com/xiaoyuCR7/mcp-skill-gate",
                        "rules": [
                            {
                                "id": rule_id,
                                "shortDescription": {
                                    "text": "Regression detected against baseline"
                                },
                                "defaultConfiguration": {"level": "error"},
                            }
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
