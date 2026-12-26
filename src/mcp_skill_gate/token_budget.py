"""Context token footprint estimator and budget audit for MCP tools & SKILL.md."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from mcp_skill_gate.models import Finding, Severity, SkillSpec, ToolSpec

DEFAULT_TOOL_TOKEN_WARN = 800
DEFAULT_SERVER_TOKEN_WARN = 8000

_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]")


def estimate_tokens(text: str) -> int:
    """Estimate LLM tokens deterministically using a fast ASCII + CJK heuristic."""
    if not text:
        return 0
    cjk_count = len(_CJK_CHAR_RE.findall(text))
    non_cjk = len(text) - cjk_count
    return max(1, math.ceil(non_cjk / 4.0 + cjk_count * 1.5))


def estimate_tool_tokens(tool: ToolSpec) -> int:
    """Estimate always-loaded context tokens for one serialized MCP tool definition."""
    payload: dict[str, Any] = {"name": tool.name}
    if tool.title:
        payload["title"] = tool.title
    if tool.description:
        payload["description"] = tool.description
    if tool.input_schema is not None:
        payload["inputSchema"] = tool.input_schema
    if tool.output_schema is not None:
        payload["outputSchema"] = tool.output_schema
    if tool.annotations:
        payload["annotations"] = tool.annotations
    try:
        serialized = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
        )
    except TypeError:
        serialized = json.dumps(
            payload, sort_keys=False, separators=(",", ":"), ensure_ascii=False, default=str
        )
    return estimate_tokens(serialized)


def estimate_skill_catalog_tokens(skill: SkillSpec) -> int:
    """Estimate always-loaded frontmatter catalog tokens for a SKILL.md entry."""
    return estimate_tokens(f"{skill.name}\n{skill.description}")


def estimate_skill_body_tokens(skill: SkillSpec) -> int:
    """Estimate on-demand body tokens loaded when a skill is activated."""
    return estimate_tokens(skill.body)


def audit_token_budget(
    skills: list[SkillSpec],
    tools: list[ToolSpec],
    *,
    max_catalog_tokens: int | None = None,
    tool_warn_threshold: int = DEFAULT_TOOL_TOKEN_WARN,
    server_warn_threshold: int = DEFAULT_SERVER_TOKEN_WARN,
) -> tuple[dict[str, Any], list[Finding]]:
    """Compute context footprint breakdown and emit bloat findings."""
    if max_catalog_tokens is not None and max_catalog_tokens < 1:
        raise ValueError(
            f"max_catalog_tokens must be a positive integer, got {max_catalog_tokens}."
        )
    findings: list[Finding] = []
    scope_stats: dict[str, dict[str, int]] = {}
    ranked_items: list[dict[str, Any]] = []

    tools_tokens = 0
    for tool in tools:
        tok = estimate_tool_tokens(tool)
        tools_tokens += tok
        scope = tool.scope or "."
        bucket = scope_stats.setdefault(scope, {"tools": 0, "skills": 0, "tokens": 0})
        bucket["tools"] += 1
        bucket["tokens"] += tok
        ranked_items.append(
            {"kind": "tool", "name": tool.name, "path": tool.path, "tokens": tok}
        )
        if tok > tool_warn_threshold:
            findings.append(
                Finding(
                    rule_id="MCP_BLOATED_TOOL_SCHEMA",
                    severity=Severity.WARNING,
                    category="budget",
                    message=(
                        f"Tool `{tool.name}` consumes ~{tok:,} estimated catalog tokens "
                        f"(threshold: {tool_warn_threshold:,})."
                    ),
                    path=tool.path,
                    line=tool.line,
                    target=tool.name,
                    suggestion=(
                        "Trim verbose tool descriptions or simplify deeply nested schema fields."
                    ),
                    metadata={"detail_key": tool.name, "estimated_tokens": tok},
                )
            )

    skills_catalog_tokens = 0
    skills_body_tokens = 0
    for skill in skills:
        cat_tok = estimate_skill_catalog_tokens(skill)
        body_tok = estimate_skill_body_tokens(skill)
        skills_catalog_tokens += cat_tok
        skills_body_tokens += body_tok
        scope = skill.scope or "."
        bucket = scope_stats.setdefault(scope, {"tools": 0, "skills": 0, "tokens": 0})
        bucket["skills"] += 1
        bucket["tokens"] += cat_tok
        ranked_items.append(
            {"kind": "skill", "name": skill.name, "path": skill.path, "tokens": cat_tok}
        )

    total_catalog_tokens = tools_tokens + skills_catalog_tokens

    by_scope = [
        {
            "scope": scope,
            "tools": stats["tools"],
            "skills": stats["skills"],
            "tokens": stats["tokens"],
        }
        for scope, stats in sorted(
            scope_stats.items(), key=lambda kv: (-kv[1]["tokens"], kv[0])
        )
    ]

    for entry in by_scope:
        if entry["tokens"] > server_warn_threshold:
            findings.append(
                Finding(
                    rule_id="MCP_SERVER_TOKEN_BLOAT",
                    severity=Severity.WARNING,
                    category="budget",
                    message=(
                        f"Scope `{entry['scope']}` consumes ~{entry['tokens']:,} estimated "
                        f"catalog tokens across {entry['tools']} tool(s) and {entry['skills']} "
                        f"skill(s) (threshold: {server_warn_threshold:,})."
                    ),
                    path=entry["scope"],
                    target=entry["scope"],
                    suggestion=(
                        "Split oversized servers, remove unused tools, or shorten descriptions."
                    ),
                    metadata={
                        "detail_key": entry["scope"],
                        "estimated_tokens": entry["tokens"],
                    },
                )
            )

    if max_catalog_tokens is not None and total_catalog_tokens > max_catalog_tokens:
        findings.append(
            Finding(
                rule_id="MCP_SERVER_TOKEN_BLOAT",
                severity=Severity.ERROR,
                category="budget",
                message=(
                    f"Total catalog footprint (~{total_catalog_tokens:,} tokens) exceeds "
                    f"configured budget ({max_catalog_tokens:,} tokens)."
                ),
                path=".",
                target="catalog",
                suggestion=(
                    "Reduce tool/skill descriptions and schemas, or raise `max_catalog_tokens`."
                ),
                metadata={
                    "detail_key": "catalog_budget",
                    "estimated_tokens": total_catalog_tokens,
                    "limit": max_catalog_tokens,
                },
            )
        )

    ranked_items.sort(key=lambda item: (-item["tokens"], item["kind"], item["name"], item["path"]))

    token_budget: dict[str, Any] = {
        "total_catalog_tokens": total_catalog_tokens,
        "tools_tokens": tools_tokens,
        "skills_catalog_tokens": skills_catalog_tokens,
        "skills_body_tokens": skills_body_tokens,
        "by_scope": by_scope,
        "top_heaviest": ranked_items[:5],
    }
    return token_budget, findings
