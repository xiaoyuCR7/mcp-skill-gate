"""Baseline vs candidate regression diff gate for eval and lint reports."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_skill_gate._version import __version__
from mcp_skill_gate.config import _strip_leading_dot_slash

_MESSAGE_SENSITIVE_RULES = frozenset(
    {
        "MCP_UNTYPED_SCHEMA",
        "MCP_INVALID_HEADER_HINT",
        "SKILL_BROKEN_LINK",
        "SKILL_INVALID_FIELD_TYPE",
        "SEC_HIDDEN_UNICODE",
        "SEC_TOOL_POISONING",
        "SEC_CREDENTIAL_EXFIL",
        "SEC_BROAD_ALLOWED_TOOLS",
        "MCP_CONFIG_HARDCODED_SECRET",
        "MCP_CONFIG_UNPINNED_NPX",
    }
)


@dataclass(slots=True)
class RoutingChange:
    """Skill or tool routing change between baseline and candidate."""

    case_id: str
    field: str
    baseline: Any
    candidate: Any

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "field": self.field,
            "baseline": self.baseline,
            "candidate": self.candidate,
        }


@dataclass(slots=True)
class ArgMutation:
    """Tool argument mutation between baseline and candidate."""

    case_id: str
    tool: str
    baseline_args: dict[str, Any]
    candidate_args: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "tool": self.tool,
            "baseline_args": self.baseline_args,
            "candidate_args": self.candidate_args,
        }


@dataclass(slots=True)
class DiffReport:
    """Structured regression diff verdict comparing baseline vs candidate."""

    kind: str  # "eval" or "lint"
    baseline_label: str
    candidate_label: str
    verdict: str  # "PASS" or "REGRESSION"
    reasons: list[str] = field(default_factory=list)
    new_failures: list[str] = field(default_factory=list)
    new_passes: list[str] = field(default_factory=list)
    routing_changes: list[RoutingChange] = field(default_factory=list)
    arg_mutations: list[ArgMutation] = field(default_factory=list)
    deltas: dict[str, Any] = field(default_factory=dict)
    max_cost_delta_pct: float | None = None

    def should_fail(self, *, fail_on_regression: bool = True) -> bool:
        return fail_on_regression and self.verdict == "REGRESSION"

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "mcp-skill-gate",
            "version": __version__,
            "kind": f"diff-{self.kind}",
            "baseline": self.baseline_label,
            "candidate": self.candidate_label,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "new_failures": list(self.new_failures),
            "new_passes": list(self.new_passes),
            "routing_changes": [rc.to_dict() for rc in self.routing_changes],
            "arg_mutations": [am.to_dict() for am in self.arg_mutations],
            "deltas": dict(self.deltas),
            "max_cost_delta_pct": self.max_cost_delta_pct,
        }


def _pct_delta(base: float, cand: float) -> float | None:
    if base == 0:
        return None
    return ((cand - base) / base) * 100.0


def _detect_report_kind(payload: dict[str, Any]) -> str:
    if payload.get("kind") == "eval" or "cases" in payload:
        return "eval"
    if payload.get("layer") == 0 or "findings" in payload:
        return "lint"
    raise ValueError("Unsupported report format: expected eval ('cases') or lint ('findings').")


def _tool_names(case_dict: dict[str, Any]) -> list[str]:
    raw_tools = case_dict.get("actual_tools", [])
    if not isinstance(raw_tools, list):
        raise ValueError("Malformed eval report: 'actual_tools' must be a list.")
    names: list[str] = []
    for item in raw_tools:
        if isinstance(item, dict) and "name" in item:
            names.append(str(item["name"]))
        elif isinstance(item, str):
            names.append(item)
    return names


def _tool_args_lists(case_dict: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    raw_tools = case_dict.get("actual_tools", [])
    if not isinstance(raw_tools, list):
        raise ValueError("Malformed eval report: 'actual_tools' must be a list.")
    result: dict[str, list[dict[str, Any]]] = {}
    for item in raw_tools:
        if isinstance(item, dict) and "name" in item:
            raw_args = item.get("args")
            if raw_args is not None and not isinstance(raw_args, dict):
                raise ValueError("Malformed eval report: tool 'args' must be a JSON object.")
            result.setdefault(str(item["name"]), []).append(dict(raw_args or {}))
    return result


def diff_eval_reports(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    *,
    baseline_label: str = "baseline",
    candidate_label: str = "candidate",
    max_cost_delta_pct: float | None = None,
) -> DiffReport:
    """Compare two eval report dicts and detect regressions, routing drift, and cost deltas."""
    if max_cost_delta_pct is not None and not math.isfinite(max_cost_delta_pct):
        raise ValueError(f"max_cost_delta_pct must be finite, got {max_cost_delta_pct!r}.")
    b_cases_raw = baseline.get("cases", [])
    c_cases_raw = candidate.get("cases", [])
    if not isinstance(b_cases_raw, list) or not isinstance(c_cases_raw, list):
        raise ValueError("Malformed eval report: 'cases' must be a list.")
    base_cases = {
        str(c["id"]): c for c in b_cases_raw
        if isinstance(c, dict) and "id" in c
    }
    cand_cases = {
        str(c["id"]): c for c in c_cases_raw
        if isinstance(c, dict) and "id" in c
    }

    new_failures: list[str] = []
    new_passes: list[str] = []
    routing_changes: list[RoutingChange] = []
    arg_mutations: list[ArgMutation] = []

    added_cases = sorted(set(cand_cases) - set(base_cases))
    removed_cases = sorted(set(base_cases) - set(cand_cases))

    for case_id in sorted(set(base_cases) & set(cand_cases)):
        b = base_cases[case_id]
        c = cand_cases[case_id]
        b_pass = bool(b.get("passed", False))
        c_pass = bool(c.get("passed", False))
        if b_pass and not c_pass:
            new_failures.append(case_id)
        elif not b_pass and c_pass:
            new_passes.append(case_id)

        if b.get("actual_skill") != c.get("actual_skill"):
            routing_changes.append(
                RoutingChange(
                    case_id=case_id,
                    field="skill",
                    baseline=b.get("actual_skill"),
                    candidate=c.get("actual_skill"),
                )
            )
        b_tools = _tool_names(b)
        c_tools = _tool_names(c)
        if b_tools != c_tools:
            routing_changes.append(
                RoutingChange(
                    case_id=case_id,
                    field="tools",
                    baseline=b_tools,
                    candidate=c_tools,
                )
            )

        b_args = _tool_args_lists(b)
        c_args = _tool_args_lists(c)
        for tool_name in sorted(set(b_args) & set(c_args)):
            b_list = b_args[tool_name]
            c_list = c_args[tool_name]
            multi = max(len(b_list), len(c_list)) > 1
            for idx in range(min(len(b_list), len(c_list))):
                if b_list[idx] != c_list[idx]:
                    label = f"{tool_name}[{idx}]" if multi else tool_name
                    arg_mutations.append(
                        ArgMutation(
                            case_id=case_id,
                            tool=label,
                            baseline_args=b_list[idx],
                            candidate_args=c_list[idx],
                        )
                    )

    for case_id in added_cases:
        c = cand_cases[case_id]
        if not bool(c.get("passed", False)):
            new_failures.append(case_id)
    new_failures.sort()

    b_sum = baseline.get("summary", {})
    c_sum = candidate.get("summary", {})
    if not isinstance(b_sum, dict) or not isinstance(c_sum, dict):
        raise ValueError("Malformed eval report: 'summary' must be a JSON object.")
    try:
        b_steps = int(b_sum.get("total_steps", sum(c.get("steps", 0) for c in base_cases.values())))
        c_steps = int(c_sum.get("total_steps", sum(c.get("steps", 0) for c in cand_cases.values())))
        b_tokens = int(
            b_sum.get("total_tokens", sum(c.get("tokens", 0) for c in base_cases.values()))
        )
        c_tokens = int(
            c_sum.get("total_tokens", sum(c.get("tokens", 0) for c in cand_cases.values()))
        )
        b_cost = float(
            b_sum.get("total_cost_usd", sum(c.get("cost_usd", 0.0) for c in base_cases.values()))
        )
        c_cost = float(
            c_sum.get("total_cost_usd", sum(c.get("cost_usd", 0.0) for c in cand_cases.values()))
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Malformed eval report numeric field: {exc}") from exc

    cost_pct = _pct_delta(b_cost, c_cost)
    deltas: dict[str, Any] = {
        "steps": {"baseline": b_steps, "candidate": c_steps, "delta": c_steps - b_steps},
        "tokens": {"baseline": b_tokens, "candidate": c_tokens, "delta": c_tokens - b_tokens},
        "cost_usd": {
            "baseline": round(b_cost, 6),
            "candidate": round(c_cost, 6),
            "delta": round(c_cost - b_cost, 6),
            "delta_pct": round(cost_pct, 2) if cost_pct is not None else None,
        },
        "trigger_f1": {
            "baseline": b_sum.get("trigger_f1"),
            "candidate": c_sum.get("trigger_f1"),
        },
    }

    if added_cases:
        deltas["added_cases"] = added_cases
    if removed_cases:
        deltas["removed_cases"] = removed_cases

    reasons: list[str] = []
    if new_failures:
        reasons.append(f"{len(new_failures)} newly failing case(s): {', '.join(new_failures)}")
    if max_cost_delta_pct is not None:
        if cost_pct is not None and cost_pct > max_cost_delta_pct:
            reasons.append(
                f"Cost delta +{cost_pct:.1f}% exceeds max threshold {max_cost_delta_pct:+.1f}%"
            )
        elif b_cost == 0 and c_cost > 0:
            reasons.append(f"Cost increased from $0.000000 to ${c_cost:.6f}")

    verdict = "REGRESSION" if reasons else "PASS"
    return DiffReport(
        kind="eval",
        baseline_label=baseline_label,
        candidate_label=candidate_label,
        verdict=verdict,
        reasons=reasons,
        new_failures=new_failures,
        new_passes=new_passes,
        routing_changes=routing_changes,
        arg_mutations=arg_mutations,
        deltas=deltas,
        max_cost_delta_pct=max_cost_delta_pct,
    )


def _finding_key(item: dict[str, Any]) -> str:
    rule_id = item.get("rule_id")
    target = item.get("target") or ""
    norm_path = _strip_leading_dot_slash(str(item.get("path") or ""))
    meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    detail_key = meta.get("detail_key")
    base = f"{rule_id}:{norm_path}:{target}"
    if detail_key is not None and str(detail_key) != "":
        return f"{base}:{detail_key}"
    if not target or rule_id in _MESSAGE_SENSITIVE_RULES:
        return f"{base}:{str(item.get('message') or '').strip()}"
    return base


def _index_findings_with_ordinals(raw_findings: list[Any]) -> dict[str, dict[str, Any]]:
    counts: dict[str, int] = {}
    indexed: dict[str, dict[str, Any]] = {}
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        base_key = _finding_key(item)
        ord_idx = counts.get(base_key, 0)
        counts[base_key] = ord_idx + 1
        key = base_key if ord_idx == 0 else f"{base_key}#{ord_idx}"
        indexed[key] = item
    return indexed


def _compact_finding_detail(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "severity": str(item.get("severity") or ""),
        "rule_id": str(item.get("rule_id") or ""),
        "path": str(item.get("path") or ""),
        "line": item.get("line"),
        "target": item.get("target"),
        "message": str(item.get("message") or ""),
    }


def _summary_catalog_tokens(summary: dict[str, Any], payload: dict[str, Any]) -> int | None:
    if "estimated_catalog_tokens" in summary and summary["estimated_catalog_tokens"] is not None:
        return int(summary["estimated_catalog_tokens"])
    tb = payload.get("token_budget")
    if isinstance(tb, dict) and tb.get("total_catalog_tokens") is not None:
        return int(tb["total_catalog_tokens"])
    return None


def _schema_type_sig(prop: Any) -> str | None:
    if not isinstance(prop, dict):
        return None
    t = prop.get("type")
    if isinstance(t, str):
        return t
    if isinstance(t, list):
        return "|".join(sorted(str(x) for x in t))
    if "anyOf" in prop:
        return "anyOf"
    if "oneOf" in prop:
        return "oneOf"
    return None


def _index_tools(
    report: dict[str, Any],
) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    by_path_name: dict[tuple[str, str], dict[str, Any]] = {}
    by_name: dict[str, list[dict[str, Any]]] = {}
    raw_tools = report.get("tools")
    if not isinstance(raw_tools, list):
        return by_path_name, by_name
    for item in raw_tools:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        path = str(item.get("path") or "")
        if not name:
            continue
        by_path_name[(path, name)] = item
        by_name.setdefault(name, []).append(item)
    return by_path_name, by_name


def _diff_catalog_changes(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
) -> dict[str, Any] | None:
    if "tools" not in baseline and "skills" not in baseline:
        return None
    if "tools" not in candidate and "skills" not in candidate:
        return None

    b_tools_raw = baseline.get("tools") if isinstance(baseline.get("tools"), list) else []
    c_tools_raw = candidate.get("tools") if isinstance(candidate.get("tools"), list) else []
    b_skills_raw = baseline.get("skills") if isinstance(baseline.get("skills"), list) else []
    c_skills_raw = candidate.get("skills") if isinstance(candidate.get("skills"), list) else []

    b_tool_names = {
        str(t.get("name") or "")
        for t in b_tools_raw
        if isinstance(t, dict) and t.get("name")
    }
    c_tool_names = {
        str(t.get("name") or "")
        for t in c_tools_raw
        if isinstance(t, dict) and t.get("name")
    }
    b_skill_names = {
        str(s.get("name") or "")
        for s in b_skills_raw
        if isinstance(s, dict) and s.get("name")
    }
    c_skill_names = {
        str(s.get("name") or "")
        for s in c_skills_raw
        if isinstance(s, dict) and s.get("name")
    }

    added_tools = sorted(c_tool_names - b_tool_names)
    removed_tools = sorted(b_tool_names - c_tool_names)
    added_skills = sorted(c_skill_names - b_skill_names)
    removed_skills = sorted(b_skill_names - c_skill_names)

    b_by_pn, b_by_n = _index_tools(baseline)
    c_by_pn, c_by_n = _index_tools(candidate)

    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    matched_b: set[tuple[str, str]] = set()
    matched_c: set[tuple[str, str]] = set()
    for key in sorted(set(b_by_pn) & set(c_by_pn)):
        pairs.append((b_by_pn[key], c_by_pn[key]))
        matched_b.add(key)
        matched_c.add(key)
    for name in sorted(set(b_by_n) & set(c_by_n)):
        rem_b = [t for t in b_by_n[name] if (str(t.get("path") or ""), name) not in matched_b]
        rem_c = [t for t in c_by_n[name] if (str(t.get("path") or ""), name) not in matched_c]
        if len(rem_b) == 1 and len(rem_c) == 1:
            pairs.append((rem_b[0], rem_c[0]))

    breaking_changes: list[dict[str, Any]] = []
    annotation_changes: list[dict[str, Any]] = []

    for tname in removed_tools:
        b_tool_path = str(b_by_n[tname][0].get("path") or "") if b_by_n.get(tname) else ""
        breaking_changes.append(
            {
                "tool": tname,
                "path": b_tool_path,
                "param": "",
                "kind": "tool_removed",
                "severity": "error",
                "detail": f"Tool `{tname}` was removed.",
            }
        )

    for b_tool, c_tool in pairs:
        tname = str(c_tool.get("name") or b_tool.get("name") or "")
        tpath = str(c_tool.get("path") or b_tool.get("path") or "")

        b_ann = b_tool.get("annotations") if isinstance(b_tool.get("annotations"), dict) else {}
        c_ann = c_tool.get("annotations") if isinstance(c_tool.get("annotations"), dict) else {}
        if b_ann != c_ann:
            annotation_changes.append(
                {"tool": tname, "path": tpath, "baseline": b_ann, "candidate": c_ann}
            )

        b_schema = b_tool.get("input_schema")
        c_schema = c_tool.get("input_schema")
        if not isinstance(b_schema, dict) or not isinstance(c_schema, dict):
            continue
        b_props = b_schema.get("properties") if isinstance(b_schema.get("properties"), dict) else {}
        c_props = c_schema.get("properties") if isinstance(c_schema.get("properties"), dict) else {}
        b_req_raw = b_schema.get("required")
        c_req_raw = c_schema.get("required")
        b_req = set(b_req_raw) if isinstance(b_req_raw, list) else set()
        c_req = set(c_req_raw) if isinstance(c_req_raw, list) else set()

        for pname in sorted(b_props):
            if pname not in c_props:
                breaking_changes.append(
                    {
                        "tool": tname,
                        "path": tpath,
                        "param": pname,
                        "kind": "param_removed",
                        "severity": "error",
                        "detail": f"Parameter `{pname}` removed from `{tname}`.",
                    }
                )
                continue

            if pname not in b_req and pname in c_req:
                breaking_changes.append(
                    {
                        "tool": tname,
                        "path": tpath,
                        "param": pname,
                        "kind": "param_made_required",
                        "severity": "error",
                        "detail": f"Optional parameter `{pname}` became required on `{tname}`.",
                    }
                )

            bp = b_props[pname] if isinstance(b_props[pname], dict) else {}
            cp = c_props[pname] if isinstance(c_props[pname], dict) else {}
            b_type = _schema_type_sig(bp)
            c_type = _schema_type_sig(cp)
            b_enum = bp.get("enum") if isinstance(bp.get("enum"), list) else None
            c_enum = cp.get("enum") if isinstance(cp.get("enum"), list) else None

            type_narrowed = False
            reason_parts: list[str] = []
            if b_type and c_type and b_type != c_type:
                type_narrowed = True
                reason_parts.append(f"type `{b_type}` -> `{c_type}`")
            if b_enum is None and c_enum is not None:
                type_narrowed = True
                reason_parts.append(f"added enum constraint {c_enum}")
            elif b_enum is not None and c_enum is not None:
                b_set = {json.dumps(v, sort_keys=True) for v in b_enum}
                c_set = {json.dumps(v, sort_keys=True) for v in c_enum}
                if not b_set.issubset(c_set):
                    type_narrowed = True
                    reason_parts.append(f"enum narrowed {b_enum} -> {c_enum}")
            if type_narrowed:
                breaking_changes.append(
                    {
                        "tool": tname,
                        "path": tpath,
                        "param": pname,
                        "kind": "param_type_changed",
                        "severity": "warning",
                        "detail": f"Parameter `{pname}` on `{tname}`: {', '.join(reason_parts)}.",
                    }
                )

            if "default" in bp and bp["default"] is not None:
                if "default" not in cp or cp["default"] is None:
                    breaking_changes.append(
                        {
                            "tool": tname,
                            "path": tpath,
                            "param": pname,
                            "kind": "param_default_removed",
                            "severity": "warning",
                            "detail": (
                                f"Default value {bp['default']!r} removed on "
                                f"`{tname}.{pname}`."
                            ),
                        }
                    )

        for pname in sorted(c_props):
            if pname not in b_props and pname in c_req:
                breaking_changes.append(
                    {
                        "tool": tname,
                        "path": tpath,
                        "param": pname,
                        "kind": "param_added_required",
                        "severity": "error",
                        "detail": f"New required parameter `{pname}` added to `{tname}`.",
                    }
                )

    if not (
        added_tools
        or removed_tools
        or added_skills
        or removed_skills
        or breaking_changes
        or annotation_changes
    ):
        return None

    return {
        "added_tools": added_tools,
        "removed_tools": removed_tools,
        "added_skills": added_skills,
        "removed_skills": removed_skills,
        "breaking_schema_changes": breaking_changes,
        "annotation_changes": annotation_changes,
    }


def diff_lint_reports(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    *,
    baseline_label: str = "baseline",
    candidate_label: str = "candidate",
    fail_on: str = "error",
) -> DiffReport:
    """Compare two Layer 0 lint report dicts and detect new errors/warnings/collisions."""
    b_findings_raw = baseline.get("findings", [])
    c_findings_raw = candidate.get("findings", [])
    if not isinstance(b_findings_raw, list) or not isinstance(c_findings_raw, list):
        raise ValueError("Malformed lint report: 'findings' must be a list.")
    base_findings = _index_findings_with_ordinals(b_findings_raw)
    cand_findings = _index_findings_with_ordinals(c_findings_raw)

    new_keys = sorted(set(cand_findings) - set(base_findings))
    fixed_keys = sorted(set(base_findings) - set(cand_findings))
    mode = fail_on.strip().lower()
    failing_sevs = {"error", "warning"} if mode == "warning" else {"error"}

    escalated_keys: list[str] = []
    for k in sorted(set(cand_findings) & set(base_findings)):
        b_sev = str(base_findings[k].get("severity") or "").lower()
        c_sev = str(cand_findings[k].get("severity") or "").lower()
        if c_sev in failing_sevs and b_sev not in failing_sevs:
            escalated_keys.append(k)

    reported_new_keys = sorted(set(new_keys) | set(escalated_keys))
    new_regressions = [
        k
        for k in reported_new_keys
        if str(cand_findings[k].get("severity") or "").lower() in failing_sevs
    ]

    b_sum = baseline.get("summary", {})
    c_sum = candidate.get("summary", {})
    if not isinstance(b_sum, dict) or not isinstance(c_sum, dict):
        raise ValueError("Malformed lint report: 'summary' must be a JSON object.")
    try:
        deltas: dict[str, Any] = {
            "errors": {
                "baseline": int(b_sum.get("errors", 0)),
                "candidate": int(c_sum.get("errors", 0)),
                "delta": int(c_sum.get("errors", 0)) - int(b_sum.get("errors", 0)),
            },
            "warnings": {
                "baseline": int(b_sum.get("warnings", 0)),
                "candidate": int(c_sum.get("warnings", 0)),
                "delta": int(c_sum.get("warnings", 0)) - int(b_sum.get("warnings", 0)),
            },
            "collisions": {
                "baseline": int(b_sum.get("collisions", 0)),
                "candidate": int(c_sum.get("collisions", 0)),
                "delta": int(c_sum.get("collisions", 0)) - int(b_sum.get("collisions", 0)),
            },
            "new_findings": [_compact_finding_detail(cand_findings[k]) for k in reported_new_keys],
            "fixed_findings": [_compact_finding_detail(base_findings[k]) for k in fixed_keys],
        }

        b_tok = _summary_catalog_tokens(b_sum, baseline)
        c_tok = _summary_catalog_tokens(c_sum, candidate)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Malformed lint report numeric field: {exc}") from exc
    if b_tok is not None or c_tok is not None:
        b_val = b_tok or 0
        c_val = c_tok or 0
        deltas["catalog_tokens"] = {
            "baseline": b_val,
            "candidate": c_val,
            "delta": c_val - b_val,
        }

    reasons: list[str] = []
    if new_regressions:
        label = "error/warning(s)" if mode == "warning" else "error(s)"
        reasons.append(f"{len(new_regressions)} newly introduced lint {label}")

    catalog_changes = _diff_catalog_changes(baseline, candidate)
    if catalog_changes is not None:
        deltas["catalog_changes"] = catalog_changes
        breaking_hits = [
            c
            for c in catalog_changes["breaking_schema_changes"]
            if str(c.get("severity") or "").lower() in failing_sevs
        ]
        if breaking_hits:
            reasons.append(f"{len(breaking_hits)} breaking schema change(s)")
            for c in breaking_hits:
                target_ref = f"{c['tool']}.{c['param']}" if c.get("param") else str(c["tool"])
                new_regressions.append(
                    f"{c['severity']}:{c['kind']}:{c['path']}:{target_ref}"
                )

    verdict = "REGRESSION" if reasons else "PASS"
    return DiffReport(
        kind="lint",
        baseline_label=baseline_label,
        candidate_label=candidate_label,
        verdict=verdict,
        reasons=reasons,
        new_failures=new_regressions,
        new_passes=fixed_keys,
        deltas=deltas,
    )


def diff_reports(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    *,
    baseline_label: str = "baseline",
    candidate_label: str = "candidate",
    max_cost_delta_pct: float | None = None,
    fail_on: str = "error",
) -> DiffReport:
    """Auto-detect eval vs lint report JSON and compute regression diff."""
    b_kind = _detect_report_kind(baseline)
    c_kind = _detect_report_kind(candidate)
    if b_kind != c_kind:
        raise ValueError(
            f"Cannot diff mismatched report types: baseline is '{b_kind}', candidate is '{c_kind}'."
        )
    if b_kind == "eval":
        return diff_eval_reports(
            baseline,
            candidate,
            baseline_label=baseline_label,
            candidate_label=candidate_label,
            max_cost_delta_pct=max_cost_delta_pct,
        )
    return diff_lint_reports(
        baseline,
        candidate,
        baseline_label=baseline_label,
        candidate_label=candidate_label,
        fail_on=fail_on,
    )


def diff_report_files(
    baseline_path: str | Path,
    candidate_path: str | Path,
    *,
    max_cost_delta_pct: float | None = None,
    fail_on: str = "error",
) -> DiffReport:
    """Load two JSON report files from disk and compute their regression diff."""
    b_path = Path(baseline_path)
    c_path = Path(candidate_path)
    if not b_path.is_file():
        raise FileNotFoundError(f"Baseline report not found: {b_path}")
    if not c_path.is_file():
        raise FileNotFoundError(f"Candidate report not found: {c_path}")
    try:
        baseline = json.loads(b_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ValueError(f"Cannot read baseline report {b_path}: {exc}") from exc
    try:
        candidate = json.loads(c_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ValueError(f"Cannot read candidate report {c_path}: {exc}") from exc
    if not isinstance(baseline, dict) or not isinstance(candidate, dict):
        raise ValueError("Report files must contain a top-level JSON object.")
    return diff_reports(
        baseline,
        candidate,
        baseline_label=b_path.name,
        candidate_label=c_path.name,
        max_cost_delta_pct=max_cost_delta_pct,
        fail_on=fail_on,
    )
