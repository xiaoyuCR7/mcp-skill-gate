"""ANSI terminal formatters for Layer 0 lint, eval, and diff reports."""

from __future__ import annotations

from mcp_skill_gate.diff import DiffReport
from mcp_skill_gate.evaluator import EvalReport
from mcp_skill_gate.models import Report, Severity, _effective_confidence
from mcp_skill_gate.reporters._common import (
    _BLUE,
    _BOLD,
    _DIM,
    _GREEN,
    _RED,
    _YELLOW,
    _format_cost_delta,
    _format_finding_loc,
    _paint,
    _sanitize_utf8,
    _sort_findings,
)


def format_terminal(
    report: Report,
    *,
    color: bool = True,
    fail_on: str = "error",
    fail_on_confidence: str = "heuristic",
) -> str:
    """Render a clean ANSI terminal summary report for Layer 0 static lint."""
    lines: list[str] = []
    status_text = (
        _paint("FAIL", f"{_BOLD}{_RED}", color)
        if report.should_fail(fail_on, min_confidence=fail_on_confidence)
        else _paint("PASS", f"{_BOLD}{_GREEN}", color)
    )
    lines.append(f"{_paint('mcp-skill-gate', _BOLD, color)} Layer 0 Static Audit  [{status_text}]")
    lines.append(f"Target: {report.target}")
    cfg_suffix = f", {report.configs_scanned} config(s)" if report.configs_scanned > 0 else ""
    lines.append(
        f"Scanned: {len(report.skills)} skill(s), {len(report.tools)} tool(s){cfg_suffix} "
        f"in {report.duration_ms:.1f} ms"
    )
    suppressed_suffix = (
        f", {report.suppressed_count} suppressed" if report.suppressed_count > 0 else ""
    )
    lines.append(
        f"Summary: {_paint(f'{report.error_count} error(s)', _RED, color)}, "
        f"{_paint(f'{report.warning_count} warning(s)', _YELLOW, color)}, "
        f"{_paint(f'{report.info_count} info', _BLUE, color)}, "
        f"{len(report.collisions)} collision(s){suppressed_suffix}"
    )
    budget = report.token_budget or {}
    total_tok = int(budget.get("total_catalog_tokens", 0))
    if total_tok > 0:
        tools_tok = int(budget.get("tools_tokens", 0))
        skills_tok = int(budget.get("skills_catalog_tokens", 0))
        lines.append(
            f"Context Footprint: ~{total_tok:,} tokens "
            f"(tools: {tools_tok:,}, skills catalog: {skills_tok:,})"
        )

    if report.findings:
        lines.append("")
        lines.append(_paint("Findings:", _BOLD, color))
        ordered = _sort_findings(report.findings)
        for finding in ordered:
            badge_color = {
                Severity.ERROR: _RED,
                Severity.WARNING: _YELLOW,
                Severity.INFO: _BLUE,
            }[finding.severity]
            badge = _paint(finding.severity.value.upper().ljust(7), badge_color, color)
            conf = _effective_confidence(finding)
            conf_label = _paint(f"[{conf}]", _DIM, color)
            loc = f"{finding.path}:{finding.line}" if finding.line else finding.path
            lines.append(f"  {badge} {finding.rule_id}  {conf_label}  {loc}")
            lines.append(f"          {finding.message}")
            if finding.suggestion:
                lines.append(_paint(f"          Fix: {finding.suggestion}", _DIM, color))

    if report.collisions:
        lines.append("")
        lines.append(_paint("Trigger Collisions:", _BOLD, color))
        for col in report.collisions:
            col_color = (
                _RED
                if col.severity == Severity.ERROR
                else (_YELLOW if col.severity == Severity.WARNING else _BLUE)
            )
            sev = _paint(col.severity.value.upper().ljust(7), col_color, color)
            lines.append(
                f"  {sev} [{col.kind}] {col.left_name} <-> {col.right_name} "
                f"(jaccard={col.jaccard:.2f}, cosine={col.tfidf_cosine:.2f})"
            )

    top_heaviest = budget.get("top_heaviest") or []
    if total_tok > 0 and top_heaviest:
        lines.append("")
        lines.append(_paint("Heaviest Context Entries:", _BOLD, color))
        for item in top_heaviest[:5]:
            lines.append(
                f"  ~{int(item['tokens']):>5,} tok  [{item['kind']}] "
                f"{item['name']}  ({item['path']})"
            )

    if not report.findings:
        lines.append("")
        if report.is_empty_scan:
            lines.append(
                _paint(
                    "No SKILL.md skills or MCP tools were found, so nothing was checked.",
                    _YELLOW,
                    color,
                )
            )
        else:
            lines.append(_paint("No static issues detected.", _GREEN, color))

    return _sanitize_utf8("\n".join(lines))


def format_eval_terminal(report: EvalReport, *, color: bool = True) -> str:
    """Render a crisp terminal scorecard for an EvalReport."""
    status_text = (
        _paint("FAIL", f"{_BOLD}{_RED}", color)
        if report.failed_cases > 0
        else _paint("PASS", f"{_BOLD}{_GREEN}", color)
    )
    case_col = max(24, min(36, max((len(r.case.id) for r in report.results), default=24) + 1))
    lines = [
        (
            f"{_paint('mcp-skill-gate', _BOLD, color)} "
            f"Eval Suite: {report.suite_name}  [{status_text}]"
        ),
        f"Backend: {report.backend}  |  Duration: {report.duration_ms:.1f} ms",
        (
            f"Cases: {report.passed_cases}/{report.total_cases} passed  |  "
            f"Precision: {report.trigger_precision:.2f}  Recall: {report.trigger_recall:.2f}  "
            f"F1: {report.trigger_f1:.2f}  FPR: {report.false_positive_rate:.2f}"
        ),
        (
            f"Tool Acc: {report.tool_accuracy:.2f}  |  "
            f"Steps: {report.total_steps}  Tokens: {report.total_tokens}  "
            f"Cost: ${report.total_cost_usd:.6f}"
        ),
    ]
    if report.runs > 1:
        lines.append(
            f"Reliability ({report.runs} runs/case): "
            f"pass@k: {report.pass_at_k:.2f}  pass^k: {report.pass_all_k:.2f}"
        )
    lines.extend(
        [
            "",
            (
                f"{'CASE':<{case_col}} {'STATUS':<8} {'CLS':<4} "
                f"{'SKILL':<20} {'TOOLS':<28} {'COST':>10}"
            ),
            f"{'-' * case_col} {'-' * 8} {'-' * 4} {'-' * 20} {'-' * 28} {'-' * 10}",
        ]
    )
    for r in report.results:
        badge = _paint("PASS", _GREEN, color) if r.passed else _paint("FAIL", _RED, color)
        pad_badge = f"{badge}    "
        skill = (r.trace.selected_skill or "—")[:19]
        tools = (", ".join(c.name for c in r.trace.called_tools) or "—")[:27]
        case_label = r.case.id[: case_col - 1]
        lines.append(
            f"{case_label:<{case_col}} {pad_badge} {r.trigger_classification.upper():<4} "
            f"{skill:<20} {tools:<28} ${r.trace.cost_usd:>9.6f}"
        )
        for msg in r.failures:
            lines.append(_paint(f"  -> {msg}", _RED, color))
    return _sanitize_utf8("\n".join(lines))


def format_diff_terminal(report: DiffReport, *, color: bool = True) -> str:
    verdict_badge = (
        _paint("REGRESSION", f"{_BOLD}{_RED}", color)
        if report.verdict == "REGRESSION"
        else _paint("PASS", f"{_BOLD}{_GREEN}", color)
    )
    lines = [
        (
            f"{_paint('mcp-skill-gate', _BOLD, color)} Regression Diff ({report.kind})  "
            f"[{verdict_badge}]"
        ),
        f"Baseline: {report.baseline_label}  ->  Candidate: {report.candidate_label}",
    ]
    if report.kind == "eval":
        lines.append(
            f"New failures: {len(report.new_failures)}  |  "
            f"New passes: {len(report.new_passes)}  |  "
            f"Routing changes: {len(report.routing_changes)}  |  "
            f"Arg mutations: {len(report.arg_mutations)}"
        )
        steps = report.deltas.get("steps", {})
        tokens = report.deltas.get("tokens", {})
        lines.append(
            f"Steps: {steps.get('baseline', 0)} -> {steps.get('candidate', 0)} "
            f"({steps.get('delta', 0):+d})  |  "
            f"Tokens: {tokens.get('baseline', 0)} -> {tokens.get('candidate', 0)} "
            f"({tokens.get('delta', 0):+d})"
        )
        lines.append(f"Cost:  {_format_cost_delta(report.deltas)}")
    else:
        lines.append(
            f"New regressions: {len(report.new_failures)}  |  "
            f"Fixed findings: {len(report.new_passes)}"
        )
        for key in ("errors", "warnings", "collisions"):
            d = report.deltas.get(key, {})
            lines.append(
                f"{key.title()}: {d.get('baseline', 0)} -> {d.get('candidate', 0)} "
                f"({d.get('delta', 0):+d})"
            )
        cat_tok = report.deltas.get("catalog_tokens")
        if isinstance(cat_tok, dict):
            lines.append(
                f"Catalog Tokens: ~{cat_tok.get('baseline', 0):,} -> "
                f"~{cat_tok.get('candidate', 0):,} ({cat_tok.get('delta', 0):+,d})"
            )

    if report.reasons:
        lines.append("")
        lines.append(_paint("Gate Verdict Reasons:", _BOLD, color))
        for reason in report.reasons:
            lines.append(_paint(f"  - {reason}", _RED, color))
    if report.kind == "lint":
        new_details = report.deltas.get("new_findings") or []
        if new_details:
            lines.append("")
            lines.append(_paint("New Lint Findings:", _BOLD, color))
            for item in new_details[:20]:
                sev = str(item.get("severity") or "").upper().ljust(7)
                rid = str(item.get("rule_id") or "")
                loc = _format_finding_loc(item)
                msg = str(item.get("message") or "")
                lines.append(f"  + {sev} {rid}  {loc} - {msg}")
            if len(new_details) > 20:
                lines.append(f"  ... {len(new_details) - 20} more new finding(s) omitted")
        fixed_details = report.deltas.get("fixed_findings") or []
        if fixed_details:
            lines.append("")
            lines.append(_paint("Fixed Lint Findings:", _BOLD, color))
            for item in fixed_details[:10]:
                sev = str(item.get("severity") or "").upper().ljust(7)
                rid = str(item.get("rule_id") or "")
                loc = _format_finding_loc(item)
                lines.append(f"  - {sev} {rid}  {loc}")
            if len(fixed_details) > 10:
                lines.append(f"  ... {len(fixed_details) - 10} more fixed finding(s) omitted")
        cat = report.deltas.get("catalog_changes")
        if isinstance(cat, dict):
            if (
                cat.get("added_tools")
                or cat.get("removed_tools")
                or cat.get("added_skills")
                or cat.get("removed_skills")
            ):
                lines.append("")
                lines.append(_paint("Catalog Changes:", _BOLD, color))
                if cat.get("added_tools"):
                    lines.append(f"  + Tools: {', '.join(cat['added_tools'])}")
                if cat.get("removed_tools"):
                    lines.append(f"  - Tools: {', '.join(cat['removed_tools'])}")
                if cat.get("added_skills"):
                    lines.append(f"  + Skills: {', '.join(cat['added_skills'])}")
                if cat.get("removed_skills"):
                    lines.append(f"  - Skills: {', '.join(cat['removed_skills'])}")
            breaking = cat.get("breaking_schema_changes") or []
            if breaking:
                lines.append("")
                lines.append(_paint("Breaking Schema Changes:", _BOLD, color))
                for bc in breaking[:20]:
                    sev = str(bc.get("severity") or "").upper().ljust(7)
                    lines.append(
                        f"  ! {sev} {bc.get('kind')}  {bc.get('path')} - {bc.get('detail')}"
                    )
    if report.routing_changes:
        lines.append("")
        lines.append(_paint("Routing Changes:", _BOLD, color))
        for rc in report.routing_changes:
            lines.append(f"  ~ {rc.case_id} [{rc.field}]: {rc.baseline!r} -> {rc.candidate!r}")
    if report.arg_mutations:
        lines.append("")
        lines.append(_paint("Argument Mutations:", _BOLD, color))
        for am in report.arg_mutations:
            lines.append(
                f"  ~ {am.case_id} ({am.tool}): {am.baseline_args!r} -> {am.candidate_args!r}"
            )
    return _sanitize_utf8("\n".join(lines))
