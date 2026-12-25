"""Orchestrates Layer 0 static scans, security checks, token budgets, and collisions."""

from __future__ import annotations

import time
from pathlib import Path

from mcp_skill_gate.config import (
    GateConfig,
    apply_config_and_baseline,
    discover_config_path,
    effective_ignore_paths,
    load_baseline,
    load_config,
    path_is_ignored,
)
from mcp_skill_gate.conflict import detect_collisions
from mcp_skill_gate.inline_ignore import InlineIgnoreResolver
from mcp_skill_gate.mcp_scanner import scan_mcp_tools_with_stats
from mcp_skill_gate.models import Report
from mcp_skill_gate.security_scanner import scan_security
from mcp_skill_gate.skill_scanner import scan_skills
from mcp_skill_gate.token_budget import audit_token_budget


def run_layer0_audit(
    target: str | Path,
    *,
    config: GateConfig | None = None,
    config_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
    cross_server_collisions: bool | None = None,
    max_catalog_tokens: int | None = None,
    min_confidence: str | None = None,
    categories: set[str] | None = None,
    min_severity: str | None = None,
) -> Report:
    """Run Layer 0 static analysis on a file or directory."""
    start = time.perf_counter()
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"Target path does not exist: {target_path}")

    active_config = config
    if active_config is None:
        resolved_cfg = Path(config_path) if config_path else discover_config_path(target_path)
        active_config = load_config(resolved_cfg) if resolved_cfg is not None else GateConfig()

    use_cross_server = (
        active_config.cross_server_collisions
        if cross_server_collisions is None
        else cross_server_collisions
    )
    effective_max_tokens = (
        active_config.max_catalog_tokens if max_catalog_tokens is None else max_catalog_tokens
    )
    eff_ignore_paths = effective_ignore_paths(active_config, target_path)

    skills, skill_findings = scan_skills(
        target_path,
        ignore_paths=eff_ignore_paths,
        cross_server=use_cross_server,
    )
    tools, mcp_findings, configs_scanned = scan_mcp_tools_with_stats(
        target_path,
        cross_server=use_cross_server,
        ignore_paths=eff_ignore_paths,
    )

    if eff_ignore_paths:
        skills = [s for s in skills if not path_is_ignored(s.path, eff_ignore_paths)]
        tools = [t for t in tools if not path_is_ignored(t.path, eff_ignore_paths)]

    collisions, collision_findings = detect_collisions(
        skills,
        tools,
        moderate_jaccard=active_config.moderate_jaccard,
        high_jaccard=active_config.high_jaccard,
        moderate_cosine=active_config.moderate_cosine,
        high_cosine=active_config.high_cosine,
        cross_server=use_cross_server,
    )
    security_findings = scan_security(skills, tools)
    token_budget, budget_findings = audit_token_budget(
        skills,
        tools,
        max_catalog_tokens=effective_max_tokens,
    )

    def _resolve_finding_path(rel_path: str) -> Path | None:
        if target_path.is_file():
            if rel_path == target_path.name or rel_path == target_path.as_posix():
                return target_path
            candidate = Path(rel_path)
            return candidate if candidate.is_file() else None
        candidate = target_path / rel_path
        return candidate if candidate.is_file() else None

    inline_resolver = InlineIgnoreResolver(_resolve_finding_path)
    baseline_fps = load_baseline(baseline_path) if baseline_path else None
    all_findings, filtered_collisions, suppressed = apply_config_and_baseline(
        [
            *skill_findings,
            *mcp_findings,
            *collision_findings,
            *security_findings,
            *budget_findings,
        ],
        collisions,
        active_config,
        baseline_fps=baseline_fps,
        target=target_path,
        min_confidence=min_confidence,
        inline_ignores=inline_resolver,
        categories=categories,
        min_severity=min_severity,
    )

    skills.sort(key=lambda s: (s.path, s.name))
    tools.sort(key=lambda t: (t.path, t.line or 0, t.name))
    all_findings.sort(
        key=lambda f: (f.path, f.line or 0, f.severity.value, f.rule_id, f.target or "", f.message)
    )
    filtered_collisions.sort(
        key=lambda c: (c.left_path, c.right_path, c.left_name, c.right_name)
    )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return Report(
        target=target_path.as_posix(),
        findings=all_findings,
        skills=skills,
        tools=tools,
        collisions=filtered_collisions,
        duration_ms=elapsed_ms,
        suppressed_count=suppressed,
        token_budget=token_budget,
        configs_scanned=configs_scanned,
        default_fail_on_confidence=active_config.fail_on_confidence,
    )
