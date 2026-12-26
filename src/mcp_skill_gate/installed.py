"""Local installed Agent Skills & MCP client configuration discovery (`--installed`)."""

from __future__ import annotations

import time
from pathlib import Path

from mcp_skill_gate.config import (
    GateConfig,
    _strip_leading_dot_slash,
    apply_config_and_baseline,
    discover_config_path,
    load_baseline,
    load_config,
    path_is_ignored,
)
from mcp_skill_gate.conflict import detect_collisions
from mcp_skill_gate.inline_ignore import InlineIgnoreResolver
from mcp_skill_gate.mcp_scanner import audit_toml_mcp_config, scan_mcp_tools_with_stats
from mcp_skill_gate.models import Finding, Report, Severity, SkillSpec, ToolSpec
from mcp_skill_gate.security_scanner import scan_security
from mcp_skill_gate.skill_scanner import scan_skills
from mcp_skill_gate.token_budget import audit_token_budget

_PROJECT_SKILL_DIRS = (
    ".claude/skills",
    ".agents/skills",
    ".codex/skills",
    ".cursor/skills",
    ".github/skills",
    ".gemini/skills",
)
_HOME_SKILL_DIRS = (
    ".claude/skills",
    ".agents/skills",
    ".codex/skills",
    ".cursor/skills",
    ".gemini/skills",
)
_PROJECT_MCP_CONFIGS = (
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
)
_HOME_MCP_CONFIGS = (
    ".claude.json",
    ".cursor/mcp.json",
    ".config/Claude/claude_desktop_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    "AppData/Roaming/Claude/claude_desktop_config.json",
    ".codeium/windsurf/mcp_config.json",
    ".gemini/settings.json",
    ".codex/config.toml",
)

_CLIENT_SCOPE_BY_DIR = {
    ".claude/skills": "claude",
    ".codex/skills": "codex",
    ".cursor/skills": "cursor",
    ".github/skills": "github",
    ".gemini/skills": "gemini",
    ".agents/skills": ".",
}


def _client_scope_for_label(base_label: str) -> str:
    cleaned = base_label.removeprefix("~/").removeprefix("./").rstrip("/")
    return _CLIENT_SCOPE_BY_DIR.get(cleaned, ".")


def _safe_resolve(path: Path) -> Path | None:
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return None


def _label_path(target: Path, cwd: Path, home: Path) -> str:
    cwd_res = _safe_resolve(cwd) or cwd
    home_res = _safe_resolve(home) or home
    for candidate in (target, _safe_resolve(target) or target):
        for base, prefix in ((cwd, ""), (cwd_res, ""), (home, "~/"), (home_res, "~/")):
            try:
                return prefix + candidate.relative_to(base).as_posix()
            except ValueError:
                pass
    return target.as_posix()


def _join_label(base_label: str, rel_path: str, is_dir: bool) -> str:
    if not is_dir:
        return base_label
    cleaned = _strip_leading_dot_slash(rel_path)
    if not cleaned or cleaned == ".":
        return base_label
    return f"{base_label}/{cleaned}"


def installed_search_locations() -> list[str]:
    """Return labels (./ = project root, ~/ = home) for every location `--installed` checks."""
    labels = [f"./{rel}/" for rel in _PROJECT_SKILL_DIRS]
    labels += [f"~/{rel}/" for rel in _HOME_SKILL_DIRS]
    labels += [f"./{rel}" for rel in _PROJECT_MCP_CONFIGS]
    labels += [f"~/{rel}" for rel in _HOME_MCP_CONFIGS]
    return labels


def discover_installed_targets(
    *,
    cwd: Path | None = None,
    home: Path | None = None,
) -> list[Path]:
    """Discover existing project-local and user-home skill dirs and MCP client config files."""
    active_cwd = _safe_resolve(cwd or Path.cwd()) or (cwd or Path.cwd())
    active_home = _safe_resolve(home or Path.home()) or (home or Path.home())

    candidates: list[Path] = []
    for rel in _PROJECT_SKILL_DIRS:
        p = active_cwd / rel
        if p.is_dir():
            candidates.append(p)
    for rel in _HOME_SKILL_DIRS:
        p = active_home / rel
        if p.is_dir():
            candidates.append(p)
    for rel in _PROJECT_MCP_CONFIGS:
        p = active_cwd / rel
        if p.is_file():
            candidates.append(p)
    for rel in _HOME_MCP_CONFIGS:
        p = active_home / rel
        if p.is_file():
            candidates.append(p)

    deduped: list[Path] = []
    seen: set[Path] = set()
    for path in candidates:
        resolved = _safe_resolve(path)
        if resolved is None:
            continue
        if resolved not in seen:
            seen.add(resolved)
            deduped.append(path)
    return deduped


def run_installed_audit(
    *,
    cwd: Path | None = None,
    home: Path | None = None,
    config: GateConfig | None = None,
    config_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
    cross_server_collisions: bool | None = None,
    max_catalog_tokens: int | None = None,
    min_confidence: str | None = None,
    categories: set[str] | None = None,
    min_severity: str | None = None,
) -> Report:
    """Audit all discovered local Agent Skills directories and MCP client config files."""
    start = time.perf_counter()
    active_cwd = _safe_resolve(cwd or Path.cwd()) or (cwd or Path.cwd())
    active_home = _safe_resolve(home or Path.home()) or (home or Path.home())

    active_config = config
    if active_config is None:
        resolved_cfg = Path(config_path) if config_path else discover_config_path(active_home)
        active_config = load_config(resolved_cfg) if resolved_cfg is not None else GateConfig()

    use_cross_server = (
        active_config.cross_server_collisions
        if cross_server_collisions is None
        else cross_server_collisions
    )
    effective_max_tokens = (
        active_config.max_catalog_tokens if max_catalog_tokens is None else max_catalog_tokens
    )

    targets = discover_installed_targets(cwd=active_cwd, home=active_home)
    skills: list[SkillSpec] = []
    tools: list[ToolSpec] = []
    raw_findings: list[Finding] = []
    seen_skill_names: dict[tuple[str, str], str] = {}
    seen_real_skill_paths: set[Path] = set()
    configs_scanned = 0

    for target in targets:
        base_label = _label_path(target, active_cwd, active_home)
        if target.is_dir():
            client_scope = _client_scope_for_label(base_label)
            dedup_scope = "." if use_cross_server else client_scope
            sub_skills, sub_findings = scan_skills(target, follow_skill_symlinks=True)
            skipped_rel_paths: set[str] = set()
            for s in sub_skills:
                real_skill = _safe_resolve(target / s.path) or (target / s.path)
                full_label = _join_label(base_label, s.path, True)
                if path_is_ignored(full_label, active_config.ignore_paths):
                    skipped_rel_paths.add(s.path)
                    skipped_rel_paths.add(full_label)
                    continue
                if real_skill in seen_real_skill_paths:
                    skipped_rel_paths.add(s.path)
                    continue
                seen_real_skill_paths.add(real_skill)
                s.path = full_label
                s.scope = client_scope
                key = (dedup_scope, s.name)
                if key in seen_skill_names:
                    raw_findings.append(
                        Finding(
                            rule_id="SKILL_DUPLICATE_NAME",
                            severity=Severity.ERROR,
                            category="skill",
                            message=(
                                f"Duplicate skill name `{s.name}` "
                                f"(already declared in {seen_skill_names[key]})."
                            ),
                            path=s.path,
                            line=1,
                            target=s.name,
                            suggestion="Ensure every installed SKILL.md declares a unique `name`.",
                        )
                    )
                else:
                    seen_skill_names[key] = s.path
                skills.append(s)
            for f in sub_findings:
                # Per-directory duplicates are re-checked per client scope above.
                if f.rule_id == "SKILL_DUPLICATE_NAME":
                    continue
                if f.path in skipped_rel_paths:
                    continue
                joined = _join_label(base_label, f.path, True)
                if joined in skipped_rel_paths:
                    continue
                f.path = joined
                raw_findings.append(f)
        elif target.suffix.lower() == ".toml":
            if path_is_ignored(base_label, active_config.ignore_paths):
                continue
            toml_findings, toml_configs = audit_toml_mcp_config(target, base_label)
            configs_scanned += toml_configs
            raw_findings.extend(toml_findings)
        else:
            if path_is_ignored(base_label, active_config.ignore_paths):
                continue
            sub_tools, sub_findings, sub_configs = scan_mcp_tools_with_stats(
                target, cross_server=use_cross_server
            )
            configs_scanned += sub_configs
            for t in sub_tools:
                t.path = _join_label(base_label, t.path, False)
                t.scope = base_label
                tools.append(t)
            for f in sub_findings:
                f.path = _join_label(base_label, f.path, False)
                raw_findings.append(f)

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

    def _resolve_installed_path(label: str) -> Path | None:
        if label.startswith("~/"):
            candidate = active_home / label[2:]
            return candidate if candidate.is_file() else None
        if label.startswith("./"):
            candidate = active_cwd / label[2:]
            return candidate if candidate.is_file() else None
        candidate = active_cwd / label
        if candidate.is_file():
            return candidate
        direct = Path(label)
        return direct if direct.is_file() else None

    inline_resolver = InlineIgnoreResolver(_resolve_installed_path)
    baseline_fps = load_baseline(baseline_path) if baseline_path else None
    all_findings, filtered_collisions, suppressed = apply_config_and_baseline(
        [*raw_findings, *collision_findings, *security_findings, *budget_findings],
        collisions,
        active_config,
        baseline_fps=baseline_fps,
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
    noun = "location" if len(targets) == 1 else "locations"
    return Report(
        target=f"installed ({len(targets)} {noun})",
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
