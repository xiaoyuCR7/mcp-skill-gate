"""Safe, deterministic auto-fixes for selected Layer 0 findings."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_skill_gate.models import Finding
from mcp_skill_gate.skill_scanner import MAX_SKILL_NAME_CHARS, VALID_NAME_RE

_FRONTMATTER_BLOCK_RE = re.compile(
    r"\A(\ufeff?---[ \t]*\r?\n)(.*?)(\r?\n(?:---|\.\.\.)[ \t]*(?:\r?\n|\Z))",
    re.DOTALL,
)
_NAME_LINE_RE = re.compile(r"^(name[ \t]*:[ \t]*)(.+?)([ \t]*)$")


def _safe_resolve(path: Path) -> Path | None:
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return None


@dataclass(slots=True)
class FixAction:
    """Single safe auto-fix operation planned or applied."""

    path: str
    rule_id: str
    description: str


@dataclass(slots=True)
class FixResult:
    """Summary of safe auto-fix operations."""

    applied: list[FixAction] = field(default_factory=list)
    files_modified: list[str] = field(default_factory=list)
    dry_run: bool = False


def _resolve_safe_path(target: Path, rel_path: str) -> Path | None:
    """Resolve finding path strictly within target without escaping via symlinks."""
    resolved_target = _safe_resolve(target)
    if resolved_target is None:
        return None
    if resolved_target.is_file():
        norm_rel = rel_path.replace("\\", "/")
        if norm_rel in {
            resolved_target.name,
            target.name,
            target.as_posix(),
            resolved_target.as_posix(),
        }:
            candidate = resolved_target
        else:
            return None
        return candidate if candidate.is_file() else None

    candidate = _safe_resolve(resolved_target / rel_path)
    if candidate is None:
        return None
    if candidate != resolved_target and resolved_target not in candidate.parents:
        return None
    return candidate if candidate.is_file() else None


def _detect_json_indent(raw: str) -> int:
    for line in raw.splitlines():
        stripped = line.lstrip(" ")
        if stripped and stripped != line:
            spaces = len(line) - len(stripped)
            if 1 <= spaces <= 8:
                return spaces
    return 2


def _fix_skill_name(
    raw: str,
    rel_path: str,
    parent_dir: str,
    rule_id: str,
) -> tuple[str, list[FixAction]]:
    if (
        not parent_dir
        or not VALID_NAME_RE.match(parent_dir)
        or len(parent_dir) > MAX_SKILL_NAME_CHARS
    ):
        return raw, []
    match = _FRONTMATTER_BLOCK_RE.match(raw)
    if not match:
        return raw, []
    prefix, fm_body, suffix = match.group(1), match.group(2), match.group(3)
    eol = "\r\n" if "\r\n" in prefix else "\n"
    lines = fm_body.split(eol)
    changed = False
    actions: list[FixAction] = []
    for idx, line in enumerate(lines):
        m = _NAME_LINE_RE.match(line)
        if not m:
            continue
        current_val = m.group(2).strip().strip("\"'")
        # Skip multiline YAML scalars or empty placeholders.
        if not current_val or current_val in {"|", ">", "|-", ">-", "|+", ">+"}:
            return raw, []
        if "#" in m.group(2) and not (
            (m.group(2).strip().startswith('"') and m.group(2).strip().endswith('"'))
            or (m.group(2).strip().startswith("'") and m.group(2).strip().endswith("'"))
        ):
            return raw, []
        if current_val == parent_dir:
            return raw, []
        lines[idx] = f"{m.group(1)}{parent_dir}{m.group(3)}"
        actions.append(
            FixAction(
                path=rel_path,
                rule_id=rule_id,
                description=f"Set frontmatter `name` from `{current_val}` to `{parent_dir}`.",
            )
        )
        changed = True
        break
    if not changed:
        return raw, []
    new_raw = prefix + eol.join(lines) + suffix + raw[match.end() :]
    return new_raw, actions


def _fix_json_manifest(
    raw: str,
    rel_path: str,
    file_findings: list[Finding],
) -> tuple[str, list[FixAction]]:
    has_bom = raw.startswith("\ufeff")
    body = raw[1:] if has_bom else raw
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        # Skip JSONC (comments/trailing commas) so user formatting and comments are preserved.
        return raw, []

    tool_items: list[dict[str, Any]] = []
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        tool_items = [item for item in data["tools"] if isinstance(item, dict)]
    elif isinstance(data, list):
        tool_items = [item for item in data if isinstance(item, dict)]
    else:
        return raw, []

    output_targets = {
        f.target for f in file_findings if f.rule_id == "MCP_INVALID_OUTPUT_SCHEMA" and f.target
    }
    has_untargeted_output = any(
        f.rule_id == "MCP_INVALID_OUTPUT_SCHEMA" and not f.target for f in file_findings
    )
    loose_targets = {
        f.target for f in file_findings if f.rule_id == "MCP_LOOSE_OBJECT_SCHEMA" and f.target
    }

    actions: list[FixAction] = []
    for item in tool_items:
        tname = str(item.get("name") or "").strip()
        if (has_untargeted_output and not tname) or (tname and tname in output_targets):
            for out_key in ("outputSchema", "output_schema"):
                if out_key in item and item[out_key] is None:
                    del item[out_key]
                    actions.append(
                        FixAction(
                            path=rel_path,
                            rule_id="MCP_INVALID_OUTPUT_SCHEMA",
                            description=f"Removed null `{out_key}` from tool `{tname}`.",
                        )
                    )
        if tname in loose_targets:
            for in_key in ("inputSchema", "input_schema"):
                if item.get(in_key) == {"type": "object"}:
                    item[in_key] = {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": False,
                    }
                    actions.append(
                        FixAction(
                            path=rel_path,
                            rule_id="MCP_LOOSE_OBJECT_SCHEMA",
                            description=(
                                f"Tightened empty `{in_key}` on tool `{tname}` to "
                                "`properties: {}, additionalProperties: false`."
                            ),
                        )
                    )

    if not actions:
        return raw, []
    indent = _detect_json_indent(body)
    eol = "\r\n" if "\r\n" in body else "\n"
    trailing_nl = eol if body.endswith(("\r\n", "\n")) else ""
    dumped = json.dumps(data, indent=indent, ensure_ascii=False)
    if eol == "\r\n":
        dumped = dumped.replace("\n", "\r\n")
    new_raw = ("\ufeff" if has_bom else "") + dumped + trailing_nl
    return new_raw, actions


def apply_safe_fixes(
    target: Path,
    findings: list[Finding],
    *,
    dry_run: bool = False,
) -> FixResult:
    """Apply safe, deterministic auto-fixes for supported findings under target."""
    fixable_rules = frozenset(
        {
            "SKILL_NAME_MISMATCH_DIR",
            "SKILL_INVALID_NAME",
            "MCP_INVALID_OUTPUT_SCHEMA",
            "MCP_LOOSE_OBJECT_SCHEMA",
        }
    )
    by_path: dict[str, list[Finding]] = {}
    for finding in findings:
        if finding.rule_id in fixable_rules:
            by_path.setdefault(finding.path, []).append(finding)

    result = FixResult(dry_run=dry_run)
    for rel_path in sorted(by_path):
        file_path = _resolve_safe_path(target, rel_path)
        if file_path is None:
            continue
        try:
            raw = file_path.read_bytes().decode("utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        file_findings = by_path[rel_path]
        updated = raw
        file_actions: list[FixAction] = []

        if file_path.name.lower() == "skill.md":
            name_finding = next(
                (
                    f
                    for f in file_findings
                    if f.rule_id in {"SKILL_NAME_MISMATCH_DIR", "SKILL_INVALID_NAME"}
                ),
                None,
            )
            if name_finding is not None:
                resolved_file = _safe_resolve(file_path) or file_path
                parent_dir = resolved_file.parent.name
                updated, acts = _fix_skill_name(updated, rel_path, parent_dir, name_finding.rule_id)
                file_actions.extend(acts)
        elif file_path.suffix.lower() == ".json":
            updated, acts = _fix_json_manifest(updated, rel_path, file_findings)
            file_actions.extend(acts)

        if file_actions and updated != raw:
            result.applied.extend(file_actions)
            result.files_modified.append(rel_path)
            if not dry_run:
                file_path.write_bytes(updated.encode("utf-8"))

    return result
