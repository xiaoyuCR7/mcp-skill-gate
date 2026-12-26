"""Shared MCP tool metadata, schema, annotation, and catalog auditing rules."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from mcp_skill_gate.config import resolve_server_scope
from mcp_skill_gate.models import Finding, Severity, ToolSpec

VALID_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*$")
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")

MIN_TOOL_DESCRIPTION_CHARS = 20

RISKY_NAME_TOKENS = frozenset(
    {
        "delete",
        "remove",
        "drop",
        "destroy",
        "purge",
        "wipe",
        "truncate",
        "exec",
        "execute",
        "shell",
        "bash",
        "eval",
        "overwrite",
        "transfer",
        "refund",
    }
)

RISKY_NAME_PHRASES = frozenset(
    {
        "write_file",
        "send_email",
    }
)

_UNAMBIGUOUS_MUTATION_NAME_TOKENS = frozenset(
    {"delete", "remove", "drop", "destroy", "purge", "wipe", "truncate", "overwrite"}
)
_UNAMBIGUOUS_MUTATION_PHRASES = frozenset({"write_file", "append_file", "edit_file"})
_NEGATED_ACTION_RE = re.compile(
    r"\b(?:never|does\s+not|doesn't|do\s+not|don't|cannot|can't|won't|will\s+not|"
    r"not\s+allowed\s+to)\b",
    re.IGNORECASE,
)
_DESTRUCTIVE_DESC_RE = re.compile(
    r"(?:\bpermanently\s+(?:delete|remove|erase|destroy|drop|wipe)\w*"
    r"|\b(?:drop|truncate)\s+(?:a\s+|the\s+)?(?:table|database|schema|collection)\b"
    r"|\b(?:deletes?|removes?|wipes?|erases?)\s+(?:all\s+|target\s+|existing\s+)?"
    r"(?:files?|records?|rows?|director(?:y|ies)|folders?)\b"
    r"|\boverwrites?\s+(?:existing\s+|target\s+)?(?:files?|data|records?)\b"
    r"|\bexecute\s+arbitrary\s+(?:shell|bash|system)\s+commands?\b)",
    re.IGNORECASE,
)
_MUTATING_DESC_RE = re.compile(
    r"(?:\bappends?\s+text\s+to\s+(?:the\s+end\s+of\s+)?a\s+file\b"
    r"|\bcreate\s+a\s+new\s+file\s+or\s+(?:completely\s+)?overwrite\b"
    r"|\bwrites?\s+(?:new\s+)?(?:content|text|data)\s+to\s+(?:a\s+|the\s+)?file\b)",
    re.IGNORECASE,
)

GUARDRAIL_CUES = (
    "confirm",
    "dry_run",
    "dry-run",
    "preview",
    "approve",
    "approval",
    "require_confirmation",
    "safety",
    "guardrail",
    "warning",
    "irreversible",
    "only when explicitly",
    "确认",
    "二次确认",
    "用户确认",
    "人工确认",
    "不可逆",
    "试运行",
    "预演",
    "预览",
    "审批",
    "批准",
    "安全提示",
    "危险操作",
    "谨慎",
    "仅在明确",
)

_READ_ONLY_LEADING_VERBS = frozenset(
    {
        "get",
        "list",
        "read",
        "fetch",
        "find",
        "search",
        "query",
        "show",
        "describe",
        "inspect",
        "view",
        "check",
        "count",
        "stat",
        "head",
        "is",
        "has",
        "can",
    }
)


def _is_risky_tool_name(name: str) -> bool:
    spaced = _CAMEL_SPLIT_RE.sub(r"\1_\2", name)
    tokens = [tok for tok in _TOKEN_SPLIT_RE.split(spaced.lower()) if tok]
    if any(tok in RISKY_NAME_TOKENS for tok in tokens):
        return True
    bigrams = {f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)}
    return bool(bigrams & RISKY_NAME_PHRASES)


def _is_unambiguous_mutation_name(name: str) -> bool:
    spaced = _CAMEL_SPLIT_RE.sub(r"\1_\2", name)
    tokens = [tok for tok in _TOKEN_SPLIT_RE.split(spaced.lower()) if tok]
    if tokens and tokens[0] in _READ_ONLY_LEADING_VERBS:
        return False
    if any(tok in _UNAMBIGUOUS_MUTATION_NAME_TOKENS for tok in tokens):
        return True
    bigrams = {f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)}
    return bool(bigrams & _UNAMBIGUOUS_MUTATION_PHRASES)


def _desc_has_non_negated(desc: str, pattern: re.Pattern[str]) -> bool:
    if not desc:
        return False
    for sentence in re.split(r"[.;!?\n]+", desc):
        match = pattern.search(sentence)
        if not match:
            continue
        prefix = sentence[: match.start()]
        if _NEGATED_ACTION_RE.search(prefix):
            continue
        return True
    return False


def _has_destructive_description(desc: str) -> bool:
    return _desc_has_non_negated(desc, _DESTRUCTIVE_DESC_RE)


def _has_mutating_description(desc: str) -> bool:
    return _has_destructive_description(desc) or _desc_has_non_negated(desc, _MUTATING_DESC_RE)


def audit_single_tool(tool: ToolSpec, findings: list[Finding]) -> None:
    """Validate one ToolSpec against MCP 2026-07-28 schema, naming, and annotation rules."""
    if not tool.name:
        findings.append(
            Finding(
                rule_id="MCP_EMPTY_NAME",
                severity=Severity.ERROR,
                category="mcp",
                message="MCP tool definition has an empty `name`.",
                path=tool.path,
                line=tool.line,
                suggestion="Set a non-empty snake_case or kebab-case tool `name`.",
            )
        )
        return

    if not VALID_TOOL_NAME_RE.match(tool.name):
        findings.append(
            Finding(
                rule_id="MCP_INVALID_NAME",
                severity=Severity.WARNING,
                category="mcp",
                message=(
                    f"Tool name `{tool.name}` does not follow lowercase "
                    "snake_case/kebab-case conventions."
                ),
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion=f"Rename `{tool.name}` to lowercase snake_case or kebab-case.",
            )
        )

    if not tool.description:
        findings.append(
            Finding(
                rule_id="MCP_MISSING_DESCRIPTION",
                severity=Severity.ERROR,
                category="mcp",
                message=f"Tool `{tool.name}` is missing a description.",
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion=("Add a concise description stating purpose, inputs, and boundaries."),
            )
        )
    elif len(tool.description) < MIN_TOOL_DESCRIPTION_CHARS:
        findings.append(
            Finding(
                rule_id="MCP_SHORT_DESCRIPTION",
                severity=Severity.WARNING,
                category="mcp",
                message=(
                    f"Tool `{tool.name}` description is very short "
                    f"({len(tool.description)} chars < {MIN_TOOL_DESCRIPTION_CHARS})."
                ),
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion="Expand the description with parameters and routing boundaries.",
            )
        )

    schema = tool.input_schema
    if schema is None:
        findings.append(
            Finding(
                rule_id="MCP_MISSING_SCHEMA",
                severity=Severity.WARNING,
                category="mcp",
                message=f"Tool `{tool.name}` has no `inputSchema`.",
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion="Provide a JSON Schema object describing accepted arguments.",
            )
        )
    elif isinstance(schema, dict):
        props = schema.get("properties")
        if props is None and schema.get("type") == "object":
            # MCP 2026-07-28 recommends {"type": "object", "additionalProperties": false}
            # for zero-argument tools; composite/ref schemas also specify shape elsewhere.
            if schema.get("additionalProperties") is not False and not any(
                k in schema for k in ("oneOf", "anyOf", "allOf", "$ref")
            ):
                findings.append(
                    Finding(
                        rule_id="MCP_LOOSE_OBJECT_SCHEMA",
                        severity=Severity.WARNING,
                        category="mcp",
                        message=(
                            f"Tool `{tool.name}` declares an object schema without `properties`."
                        ),
                        path=tool.path,
                        line=tool.line,
                        target=tool.name,
                        suggestion=(
                            "Add `properties`, or use "
                            '`{"type": "object", "additionalProperties": false}` '
                            "for zero-argument tools."
                        ),
                    )
                )
        elif isinstance(props, dict):
            if schema.get("additionalProperties") is True:
                findings.append(
                    Finding(
                        rule_id="MCP_LOOSE_OBJECT_SCHEMA",
                        severity=Severity.INFO,
                        category="mcp",
                        message=(f"Tool `{tool.name}` allows `additionalProperties: true`."),
                        path=tool.path,
                        line=tool.line,
                        target=tool.name,
                    )
                )
            for prop_name, prop_def in props.items():
                if not isinstance(prop_def, dict):
                    findings.append(
                        Finding(
                            rule_id="MCP_UNTYPED_SCHEMA",
                            severity=Severity.WARNING,
                            category="mcp",
                            message=(
                                f"Tool `{tool.name}` parameter `{prop_name}` schema "
                                "is not an object."
                            ),
                            path=tool.path,
                            line=tool.line,
                            target=tool.name,
                            metadata={"detail_key": prop_name},
                        )
                    )
                    continue
                has_type = any(
                    key in prop_def
                    for key in ("type", "anyOf", "oneOf", "allOf", "$ref", "enum", "const")
                )
                if not has_type:
                    findings.append(
                        Finding(
                            rule_id="MCP_UNTYPED_SCHEMA",
                            severity=Severity.WARNING,
                            category="mcp",
                            message=(
                                f"Tool `{tool.name}` parameter `{prop_name}` lacks "
                                "an explicit type annotation."
                            ),
                            path=tool.path,
                            line=tool.line,
                            target=tool.name,
                            suggestion=(
                                f"Add a JSON Schema `type` or Python annotation for `{prop_name}`."
                            ),
                            metadata={"detail_key": prop_name},
                        )
                    )
                if "x-mcp-header" in prop_def:
                    hdr = prop_def["x-mcp-header"]
                    if not isinstance(hdr, str) or not hdr.strip():
                        findings.append(
                            Finding(
                                rule_id="MCP_INVALID_HEADER_HINT",
                                severity=Severity.ERROR,
                                category="mcp",
                                message=(
                                    f"Tool `{tool.name}` parameter `{prop_name}` has an "
                                    "empty or non-string `x-mcp-header` annotation."
                                ),
                                path=tool.path,
                                line=tool.line,
                                target=tool.name,
                                suggestion="Set `x-mcp-header` to a non-empty header suffix.",
                                metadata={"detail_key": prop_name},
                            )
                        )

    if tool.output_schema is not None and not isinstance(tool.output_schema, dict):
        findings.append(
            Finding(
                rule_id="MCP_INVALID_OUTPUT_SCHEMA",
                severity=Severity.ERROR,
                category="mcp",
                message=f"Tool `{tool.name}` has an invalid non-object `outputSchema`.",
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion="Omit `outputSchema` or provide a JSON Schema object.",
            )
        )

    read_only_hint = tool.annotations.get("readOnlyHint")
    destructive_hint = tool.annotations.get("destructiveHint")
    if read_only_hint is True and destructive_hint is True:
        findings.append(
            Finding(
                rule_id="MCP_CONFLICTING_ANNOTATIONS",
                severity=Severity.ERROR,
                category="mcp",
                message=(
                    f"Tool `{tool.name}` sets both `readOnlyHint: true` and "
                    "`destructiveHint: true`."
                ),
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion="Set `destructiveHint: false` for read-only tools.",
            )
        )
    elif read_only_hint is True and (
        _is_unambiguous_mutation_name(tool.name) or _has_mutating_description(tool.description)
    ):
        findings.append(
            Finding(
                rule_id="MCP_CONFLICTING_ANNOTATIONS",
                severity=Severity.ERROR,
                category="mcp",
                message=(
                    f"Tool `{tool.name}` sets `readOnlyHint: true` despite a mutating or "
                    "destructive name/description."
                ),
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion=(
                    "Set `readOnlyHint: false` on tools that create, modify, or delete state."
                ),
            )
        )

    desc_lower = tool.description.lower()
    if destructive_hint is True:
        is_risky = True
    elif destructive_hint is False or read_only_hint is True:
        is_risky = False
    else:
        is_risky = _is_risky_tool_name(tool.name) or _has_destructive_description(tool.description)
    if is_risky:
        has_guardrail = any(cue in desc_lower for cue in GUARDRAIL_CUES)
        has_confirm_param = False
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            prop_keys = {k.lower() for k in schema["properties"]}
            has_confirm_param = any(
                key in prop_keys
                for key in (
                    "confirm",
                    "confirmed",
                    "dry_run",
                    "dryrun",
                    "force_confirm",
                    "require_confirmation",
                    "approval",
                )
            )
        if not has_guardrail and not has_confirm_param:
            findings.append(
                Finding(
                    rule_id="MCP_RISKY_TOOL_NO_GUARDRAIL",
                    severity=Severity.ERROR,
                    category="mcp",
                    message=(
                        f"Potentially destructive tool `{tool.name}` has no confirmation or "
                        "dry-run guardrail in its description or schema."
                    ),
                    path=tool.path,
                    line=tool.line,
                    target=tool.name,
                    suggestion=(
                        "Document confirmation requirements and/or add "
                        "`dry_run` / `confirm` parameters."
                    ),
                )
            )


def audit_tool_catalog(
    tools: list[ToolSpec],
    *,
    target_label: str,
    is_file: bool = False,
    cross_server: bool = False,
    scope_target: Path | None = None,
) -> list[Finding]:
    """Run per-tool, duplicate-name, and prefix-crowding checks on a list of tools."""
    findings: list[Finding] = []
    seen_names: dict[tuple[str, str, str], str] = {}
    prefix_counts: Counter[tuple[str, str]] = Counter()
    for tool in tools:
        if scope_target is not None:
            tool.scope = resolve_server_scope(tool.path, scope_target, kind="tool")
        audit_single_tool(tool, findings)
        if tool.name:
            dedup_scope = "." if cross_server else (tool.scope or ".")
            key = (dedup_scope, tool.name, tool.version or "")
            if key in seen_names:
                findings.append(
                    Finding(
                        rule_id="MCP_DUPLICATE_TOOL_NAME",
                        severity=Severity.ERROR,
                        category="mcp",
                        message=(
                            f"Duplicate MCP tool name `{tool.name}` "
                            f"(also declared in {seen_names[key]})."
                        ),
                        path=tool.path,
                        line=tool.line,
                        target=tool.name,
                        suggestion=("Rename or namespace duplicate tools to prevent collisions."),
                    )
                )
            else:
                seen_names[key] = tool.path
            if "_" in tool.name:
                prefix_counts[(dedup_scope, tool.name.split("_", 1)[0])] += 1

    for (scope_key, prefix), count in sorted(prefix_counts.items()):
        if count >= 4:
            findings.append(
                Finding(
                    rule_id="MCP_PREFIX_CROWDING",
                    severity=Severity.INFO,
                    category="mcp",
                    message=(
                        f"{count} tools share the `{prefix}_*` prefix; "
                        "verify descriptions disambiguate clearly."
                    ),
                    path=target_label if is_file else scope_key,
                    target=f"{prefix}_*",
                    suggestion=(
                        f"Add explicit scope/boundary wording to distinguish `{prefix}_*` tools."
                    ),
                )
            )
    return findings
