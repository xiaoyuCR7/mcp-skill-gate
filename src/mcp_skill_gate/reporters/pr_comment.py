"""GitHub PR Markdown comment formatters for Layer 0 lint, eval, and diff reports."""

from __future__ import annotations

from mcp_skill_gate.diff import DiffReport
from mcp_skill_gate.evaluator import EvalReport
from mcp_skill_gate.models import Report, _effective_confidence
from mcp_skill_gate.reporters._common import (
    _escape_md_prose,
    _format_finding_loc,
    _md_code_cell,
    _sanitize_utf8,
    _sort_findings,
)


def format_pr_comment(
    report: Report,
    *,
    fail_on: str = "error",
    fail_on_confidence: str = "heuristic",
) -> str:
    """Render a GitHub PR Markdown comment for a Layer 0 static lint report."""
    status = "FAIL" if report.should_fail(fail_on, min_confidence=fail_on_confidence) else "PASS"
    lines = [
        f"## mcp-skill-gate Layer 0 Audit: **{status}**",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Skills Scanned | {len(report.skills)} |",
        f"| MCP Tools Scanned | {len(report.tools)} |",
    ]
    if report.configs_scanned > 0:
        lines.append(f"| MCP Configs Scanned | {report.configs_scanned} |")
    lines.extend(
        [
            f"| Errors | {report.error_count} |",
            f"| Warnings | {report.warning_count} |",
            f"| Info | {report.info_count} |",
            f"| Trigger Collisions | {len(report.collisions)} |",
        ]
    )
    total_tok = int((report.token_budget or {}).get("total_catalog_tokens", 0))
    if total_tok > 0:
        lines.append(f"| Context Footprint | ~{total_tok:,} tokens |")
    if report.suppressed_count > 0:
        lines.append(f"| Suppressed (Baseline) | {report.suppressed_count} |")
    lines.append(f"| Duration | {report.duration_ms:.1f} ms |")
    if report.findings:
        lines.extend(
            [
                "",
                "### Findings",
                "",
                "| Severity | Rule | Confidence | Location | Message |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        ordered = _sort_findings(report.findings)
        for f in ordered[:25]:
            loc = _md_code_cell(f"{f.path}:{f.line}" if f.line else f.path)
            conf = _effective_confidence(f)
            safe_msg = _escape_md_prose(f.message)
            if f.suggestion:
                msg = f"{safe_msg}<br><sub>Fix: {_escape_md_prose(f.suggestion)}</sub>"
            else:
                msg = safe_msg
            lines.append(
                f"| {_md_code_cell(f.severity.value.upper())} | {_md_code_cell(f.rule_id)} | "
                f"{_md_code_cell(conf)} | {loc} | {msg} |"
            )
        if len(ordered) > 25:
            lines.append(f"| ... | | | | {len(ordered) - 25} more finding(s) omitted |")
    elif report.is_empty_scan:
        lines.extend(
            [
                "",
                "No SKILL.md skills, MCP tools, or MCP configs were found, so nothing was checked.",
            ]
        )
    else:
        lines.extend(["", "No static issues detected."])
    return _sanitize_utf8("\n".join(lines))


def format_eval_pr_comment(report: EvalReport) -> str:
    status = "FAIL" if report.failed_cases > 0 else "PASS"
    lines = [
        f"## mcp-skill-gate Eval Suite {_md_code_cell(report.suite_name)}: **{status}**",
        "",
        f"Backend: {_md_code_cell(report.backend)} &middot; "
        f"Duration: `{report.duration_ms:.1f} ms`",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Passed Cases | {report.passed_cases} / {report.total_cases} |",
        f"| Trigger Precision | {report.trigger_precision:.2f} |",
        f"| Trigger Recall | {report.trigger_recall:.2f} |",
        f"| Trigger F1 | {report.trigger_f1:.2f} |",
        f"| False Positive Rate | {report.false_positive_rate:.2f} |",
        f"| Tool Accuracy | {report.tool_accuracy:.2f} |",
        f"| Total Steps | {report.total_steps} |",
        f"| Total Tokens | {report.total_tokens} |",
        f"| Total Cost | ${report.total_cost_usd:.6f} |",
    ]
    if report.runs > 1:
        lines.extend(
            [
                f"| Runs / Case | {report.runs} |",
                f"| pass@k | {report.pass_at_k:.2f} |",
                f"| pass^k | {report.pass_all_k:.2f} |",
            ]
        )
    lines.extend(
        [
            "",
            "| Case | Result | Skill | Tools | Failures |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for r in report.results:
        res = "PASS" if r.passed else "FAIL"
        skill = r.trace.selected_skill or "—"
        tools = ", ".join(c.name for c in r.trace.called_tools) or "—"
        fail_text = _escape_md_prose("; ".join(r.failures)) if r.failures else "—"
        lines.append(
            f"| {_md_code_cell(r.case.id)} | **{res}** | {_md_code_cell(skill)} | "
            f"{_md_code_cell(tools)} | {fail_text} |"
        )
    return _sanitize_utf8("\n".join(lines))


def format_diff_pr_comment(report: DiffReport) -> str:
    lines = [
        f"## mcp-skill-gate Regression Diff ({report.kind}): **{report.verdict}**",
        "",
        f"Comparing {_md_code_cell(report.baseline_label)} &rarr; "
        f"{_md_code_cell(report.candidate_label)}",
        "",
        "| Signal | Count |",
        "| --- | ---: |",
    ]
    if report.kind == "eval":
        cost = report.deltas.get("cost_usd", {})
        pct = cost.get("delta_pct")
        pct_str = f" ({pct:+.1f}%)" if pct is not None else ""
        lines.extend(
            [
                f"| New Failures | {len(report.new_failures)} |",
                f"| New Passes | {len(report.new_passes)} |",
                f"| Routing Changes | {len(report.routing_changes)} |",
                f"| Argument Mutations | {len(report.arg_mutations)} |",
                f"| Cost Delta | ${cost.get('delta', 0):+.6f}{pct_str} |",
                f"| Step Delta | {report.deltas.get('steps', {}).get('delta', 0):+d} |",
                f"| Token Delta | {report.deltas.get('tokens', {}).get('delta', 0):+d} |",
            ]
        )
    else:
        lines.extend(
            [
                f"| New Regressions | {len(report.new_failures)} |",
                f"| Fixed Findings | {len(report.new_passes)} |",
                f"| Error Delta | {report.deltas.get('errors', {}).get('delta', 0):+d} |",
                f"| Warning Delta | {report.deltas.get('warnings', {}).get('delta', 0):+d} |",
                f"| Collision Delta | {report.deltas.get('collisions', {}).get('delta', 0):+d} |",
            ]
        )
        cat_tok = report.deltas.get("catalog_tokens")
        if isinstance(cat_tok, dict):
            lines.append(f"| Catalog Token Delta | {cat_tok.get('delta', 0):+,d} |")
    if report.reasons:
        lines.extend(["", "### Verdict Reasons", ""])
        for reason in report.reasons:
            lines.append(f"- {_escape_md_prose(reason)}")
    if report.kind == "lint":
        new_details = report.deltas.get("new_findings") or []
        if new_details:
            lines.extend(
                [
                    "",
                    "### New Lint Findings",
                    "",
                    "| Severity | Rule | Location | Message |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for item in new_details[:20]:
                sev = _md_code_cell(str(item.get("severity") or "").upper())
                rid = _md_code_cell(str(item.get("rule_id") or ""))
                loc = _md_code_cell(_format_finding_loc(item))
                msg = _escape_md_prose(str(item.get("message") or ""))
                lines.append(f"| {sev} | {rid} | {loc} | {msg} |")
            if len(new_details) > 20:
                lines.append(f"| ... | | | {len(new_details) - 20} more finding(s) omitted |")
        cat = report.deltas.get("catalog_changes")
        if isinstance(cat, dict):
            cat_bullets: list[str] = []
            for label, key in (
                ("Added tools", "added_tools"),
                ("Removed tools", "removed_tools"),
                ("Added skills", "added_skills"),
                ("Removed skills", "removed_skills"),
            ):
                items = cat.get(key)
                if items:
                    joined = ", ".join(_md_code_cell(str(x)) for x in items)
                    cat_bullets.append(f"- **{label}**: {joined}")
            if cat_bullets:
                lines.extend(["", "### Catalog Changes", "", *cat_bullets])
            ann_changes = cat.get("annotation_changes") or []
            if ann_changes:
                lines.extend(
                    [
                        "",
                        "### Annotation Changes",
                        "",
                        "| Tool | Baseline | Candidate |",
                        "| --- | --- | --- |",
                    ]
                )
                for ac in ann_changes[:20]:
                    lines.append(
                        f"| {_md_code_cell(str(ac.get('tool') or ''))} | "
                        f"{_md_code_cell(str(ac.get('baseline') or {}))} | "
                        f"{_md_code_cell(str(ac.get('candidate') or {}))} |"
                    )
                if len(ann_changes) > 20:
                    lines.append(f"| ... | | {len(ann_changes) - 20} more change(s) omitted |")
            breaking = cat.get("breaking_schema_changes") or []
            if breaking:
                lines.extend(
                    [
                        "",
                        "### Breaking Schema Changes",
                        "",
                        "| Severity | Change | Tool | Parameter | Detail |",
                        "| --- | --- | --- | --- | --- |",
                    ]
                )
                for bc in breaking[:20]:
                    lines.append(
                        f"| {_md_code_cell(str(bc.get('severity') or '').upper())} | "
                        f"{_md_code_cell(str(bc.get('kind') or ''))} | "
                        f"{_md_code_cell(str(bc.get('tool') or ''))} | "
                        f"{_md_code_cell(str(bc.get('param') or ''))} | "
                        f"{_escape_md_prose(str(bc.get('detail') or ''))} |"
                    )
                if len(breaking) > 20:
                    lines.append(f"| ... | | | | {len(breaking) - 20} more change(s) omitted |")
    if report.routing_changes:
        lines.extend(
            [
                "",
                "### Routing Changes",
                "",
                "| Case | Field | Baseline | Candidate |",
                "| --- | --- | --- | --- |",
            ]
        )
        for rc in report.routing_changes:
            lines.append(
                f"| {_md_code_cell(rc.case_id)} | {_md_code_cell(rc.field)} | "
                f"{_md_code_cell(str(rc.baseline))} | "
                f"{_md_code_cell(str(rc.candidate))} |"
            )
    if report.arg_mutations:
        lines.extend(
            [
                "",
                "### Argument Mutations",
                "",
                "| Case | Tool | Baseline Args | Candidate Args |",
                "| --- | --- | --- | --- |",
            ]
        )
        for am in report.arg_mutations:
            lines.append(
                f"| {_md_code_cell(am.case_id)} | {_md_code_cell(am.tool)} | "
                f"{_md_code_cell(str(am.baseline_args))} | "
                f"{_md_code_cell(str(am.candidate_args))} |"
            )
    return _sanitize_utf8("\n".join(lines))
