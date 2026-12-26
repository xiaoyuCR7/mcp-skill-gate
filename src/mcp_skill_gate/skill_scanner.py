"""Layer 0 static scanner for SKILL.md agent skill definitions."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from mcp_skill_gate.config import path_is_ignored, resolve_server_scope
from mcp_skill_gate.models import Finding, Severity, SkillSpec

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    ".next",
    "coverage",
    "out",
    ".venv",
    "venv",
    ".pytest_cache",
    ".ruff_cache",
}
TEST_FIXTURE_DIRS = frozenset({"tests", "test", "__tests__", "snapshots", "__snapshots__"})
MAX_SKILL_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
VALID_NAME_RE = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9]+)*$")
MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FRONTMATTER_RE = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)

MAX_SKILL_LINES = 500
MAX_SKILL_CHARS = 25_000
MIN_DESCRIPTION_CHARS = 25
MAX_SKILL_NAME_CHARS = 64
MAX_DESCRIPTION_CHARS = 1024
MAX_COMPATIBILITY_CHARS = 500

PLACEHOLDER_LINKS = frozenset({
    "url",
    "href",
    "link",
    "example",
    "target",
    "path",
    "file",
    "...",
})

VAGUE_PHRASES = (
    "helps with anything",
    "general assistant",
    "general purpose",
    "misc helper",
    "various tasks",
    "use this skill for tasks",
    "do stuff",
    "all things",
)

BOUNDARY_CUES = (
    "do not use",
    "don't use",
    "not for",
    "when to use",
    "when not to use",
    "avoid using",
    "only use",
    "out of scope",
    "do not trigger",
    "skip when",
    "不要用于",
    "不要使用",
    "不适用于",
    "请勿用于",
    "仅用于",
    "适用场景",
    "不适用",
    "禁止用于",
    "不要触发",
    "使用边界",
)


def _safe_resolve(path: Path) -> Path | None:
    """Resolve path without raising on OS errors or symlink loops."""
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return None


def _iter_skill_files(root: Path, *, follow_skill_symlinks: bool = False) -> list[Path]:
    if root.is_file():
        return [root] if root.name.lower() == "skill.md" else []
    files: list[Path] = []
    seen_real_files: set[Path] = set()
    visited_dirs: set[Path] = set()

    def _walk_dir(start_dir: Path) -> None:
        for dirpath, dirnames, filenames in os.walk(start_dir, followlinks=False):
            dp = Path(dirpath)
            dp_real = _safe_resolve(dp)
            if dp_real is None:
                dirnames[:] = []
                continue
            if dp_real in visited_dirs:
                dirnames[:] = []
                continue
            visited_dirs.add(dp_real)
            dirnames[:] = sorted(
                d for d in dirnames if d not in IGNORED_DIRS and d not in TEST_FIXTURE_DIRS
            )
            for fname in sorted(filenames):
                if fname.lower() == "skill.md":
                    candidate = dp / fname
                    real_file = _safe_resolve(candidate) or candidate
                    if real_file not in seen_real_files:
                        seen_real_files.add(real_file)
                        files.append(candidate)

    _walk_dir(root)

    if follow_skill_symlinks and root.is_dir():
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name)
        except OSError:
            entries = []
        root_real = _safe_resolve(root) or root
        for entry in entries:
            if not entry.is_symlink() or not entry.is_dir():
                continue
            if entry.name in IGNORED_DIRS or entry.name in TEST_FIXTURE_DIRS:
                continue
            target_real = _safe_resolve(entry)
            if target_real is None:
                continue
            if target_real in visited_dirs:
                continue
            # Also skip symlink pointing back to root or an ancestor of root
            if target_real == root_real or target_real in root_real.parents:
                continue
            # Preserve entry path prefix for readable relative paths while scanning real dir
            for fname in ("SKILL.md", "skill.md"):
                cand = entry / fname
                if cand.is_file():
                    real_file = _safe_resolve(cand) or cand
                    if real_file not in seen_real_files:
                        seen_real_files.add(real_file)
                        files.append(cand)
                    break
            else:
                try:
                    sub_entries = sorted(entry.iterdir(), key=lambda p: p.name)
                except OSError:
                    sub_entries = []
                for sub in sub_entries:
                    if sub.is_file() and sub.name.lower() == "skill.md":
                        real_file = _safe_resolve(sub) or sub
                        if real_file not in seen_real_files:
                            seen_real_files.add(real_file)
                            files.append(sub)
            visited_dirs.add(target_real)

    return files


def _display_path(path: Path, base: Path) -> str:
    try:
        if base.is_dir():
            return path.relative_to(base).as_posix()
        return path.name
    except ValueError:
        return path.as_posix()


def parse_frontmatter(text: str) -> tuple[dict[str, Any] | None, str, str | None]:
    """Extract YAML frontmatter from SKILL.md content.

    Returns (data, body, error_message).
    """
    match = FRONTMATTER_RE.match(text)
    if not match:
        return None, text, "missing_frontmatter"
    raw_yaml = match.group(1)
    body = text[match.end() :]
    try:
        parsed = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        return None, body, f"invalid_yaml: {exc}"
    if parsed is None:
        return {}, body, None
    if not isinstance(parsed, dict):
        return None, body, "invalid_yaml: frontmatter must be a mapping"
    return parsed, body, None


_INLINE_CODE_RE = re.compile(r"`[^`]*`")


def _body_start_line(text: str) -> int:
    match = FRONTMATTER_RE.match(text)
    if not match:
        return 1
    return text[: match.end()].count("\n") + 1


_FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")


def _extract_relative_links_with_lines(body: str) -> list[tuple[str, int]]:
    links: list[tuple[str, int]] = []
    fence: tuple[str, int] | None = None
    for line_no, line in enumerate(body.splitlines(), start=1):
        fence_match = _FENCE_OPEN_RE.match(line)
        if fence is None:
            if fence_match:
                ticks, info = fence_match.group(1), fence_match.group(2)
                if not (ticks[0] == "`" and "`" in info):
                    fence = (ticks[0], len(ticks))
                    continue
        else:
            fence_char, fence_len = fence
            if (
                fence_match
                and fence_match.group(1)[0] == fence_char
                and len(fence_match.group(1)) >= fence_len
                and not fence_match.group(2).strip()
            ):
                fence = None
            continue
        line_no_code = _INLINE_CODE_RE.sub("", line)
        for raw_target in MARKDOWN_LINK_RE.findall(line_no_code):
            stripped_raw = raw_target.strip()
            # Skip angle-bracket or brace template placeholders like <url> or {path}
            if (
                (stripped_raw.startswith("<") and stripped_raw.endswith(">"))
                or (stripped_raw.startswith("{") and stripped_raw.endswith("}"))
            ):
                continue
            target = stripped_raw.strip("<>")
            if (
                not target
                or target.startswith("#")
                or target.lower().startswith(
                    (
                        "http://",
                        "https://",
                        "mailto:",
                        "file://",
                        "data:",
                        "javascript:",
                        "tel:",
                        "ftp:",
                    )
                )
            ):
                continue
            target_no_anchor = target.split("#", 1)[0].split("?", 1)[0]
            if not target_no_anchor:
                continue
            lower_target = target_no_anchor.lower()
            if (
                lower_target in PLACEHOLDER_LINKS
                or lower_target.startswith("path/to/")
                or "{" in target_no_anchor
                or "}" in target_no_anchor
            ):
                continue
            links.append((target_no_anchor, line_no))
    return links


def _extract_relative_links(body: str) -> list[str]:
    return [link for link, _ in _extract_relative_links_with_lines(body)]


def scan_skills(
    target: Path,
    *,
    ignore_paths: list[str] | None = None,
    follow_skill_symlinks: bool = False,
    cross_server: bool = False,
) -> tuple[list[SkillSpec], list[Finding]]:
    """Scan a file or directory for SKILL.md files and return specs + findings."""
    skills: list[SkillSpec] = []
    findings: list[Finding] = []
    seen_names: dict[tuple[str, str], str] = {}

    for skill_path in _iter_skill_files(target, follow_skill_symlinks=follow_skill_symlinks):
        rel_path = _display_path(skill_path, target)
        if path_is_ignored(rel_path, ignore_paths):
            continue
        skill_scope = resolve_server_scope(rel_path, target, kind="skill")
        if skill_path.name != "SKILL.md":
            findings.append(
                Finding(
                    rule_id="SKILL_INVALID_FILENAME",
                    severity=Severity.ERROR,
                    category="skill",
                    message=(
                        f"Skill file `{skill_path.name}` must be named `SKILL.md` "
                        "(case-sensitive per agentskills.io spec)."
                    ),
                    path=rel_path,
                    line=1,
                    suggestion="Rename the file to `SKILL.md`.",
                )
            )
        try:
            if skill_path.stat().st_size > MAX_SKILL_FILE_BYTES:
                findings.append(
                    Finding(
                        rule_id="SKILL_TOO_LARGE",
                        severity=Severity.WARNING,
                        category="skill",
                        message="SKILL.md exceeds the 2 MiB safety size cap and was skipped.",
                        path=rel_path,
                        line=1,
                    )
                )
                continue
            raw_bytes = skill_path.read_bytes()
            text = raw_bytes.decode("utf-8-sig").replace("\r\n", "\n")
            if "\x00" in text[:4096]:
                continue
        except UnicodeDecodeError as exc:
            findings.append(
                Finding(
                    rule_id="SKILL_ENCODING",
                    severity=Severity.ERROR,
                    category="skill",
                    message=f"SKILL.md is not valid UTF-8: {exc}",
                    path=rel_path,
                    line=1,
                    suggestion="Re-save SKILL.md using UTF-8 encoding.",
                )
            )
            continue
        except OSError as exc:
            findings.append(
                Finding(
                    rule_id="SKILL_READ_ERROR",
                    severity=Severity.WARNING,
                    category="skill",
                    message=f"Failed to read SKILL.md: {exc}",
                    path=rel_path,
                    line=1,
                )
            )
            continue

        line_count = len(text.splitlines())
        char_count = len(text)
        frontmatter, body, err = parse_frontmatter(text)

        if err == "missing_frontmatter":
            findings.append(
                Finding(
                    rule_id="SKILL_MISSING_FRONTMATTER",
                    severity=Severity.ERROR,
                    category="skill",
                    message="Missing YAML frontmatter block delimited by '---'.",
                    path=rel_path,
                    line=1,
                    suggestion="Add a YAML frontmatter block with `name` and `description`.",
                )
            )
            frontmatter = {}
        elif err is not None:
            findings.append(
                Finding(
                    rule_id="SKILL_INVALID_YAML",
                    severity=Severity.ERROR,
                    category="skill",
                    message=f"Invalid YAML frontmatter: {err.removeprefix('invalid_yaml: ')}",
                    path=rel_path,
                    line=1,
                    suggestion="Fix YAML syntax errors in the frontmatter header.",
                )
            )
            frontmatter = {}

        assert frontmatter is not None
        raw_name = frontmatter.get("name")
        raw_desc = frontmatter.get("description")
        name = raw_name.strip() if isinstance(raw_name, str) else ""
        description = raw_desc.strip() if isinstance(raw_desc, str) else ""

        if "name" not in frontmatter or raw_name is None:
            findings.append(
                Finding(
                    rule_id="SKILL_MISSING_NAME",
                    severity=Severity.ERROR,
                    category="skill",
                    message="Frontmatter is missing required field `name`.",
                    path=rel_path,
                    line=1,
                    suggestion="Set `name` to a concise lowercase identifier (e.g. `pdf-editor`).",
                )
            )
        elif not name:
            findings.append(
                Finding(
                    rule_id="SKILL_EMPTY_NAME",
                    severity=Severity.ERROR,
                    category="skill",
                    message="Frontmatter field `name` is empty.",
                    path=rel_path,
                    line=1,
                    suggestion="Provide a non-empty string for `name`.",
                )
            )
        else:
            if not VALID_NAME_RE.match(name):
                findings.append(
                    Finding(
                        rule_id="SKILL_INVALID_NAME",
                        severity=Severity.WARNING,
                        category="skill",
                        message=(
                            f"Skill name `{name}` should use lowercase letters, "
                            "digits, '-' or '_'."
                        ),
                        path=rel_path,
                        line=1,
                        target=name,
                    )
                )
            if len(name) > MAX_SKILL_NAME_CHARS:
                findings.append(
                    Finding(
                        rule_id="SKILL_NAME_TOO_LONG",
                        severity=Severity.WARNING,
                        category="skill",
                        message=(
                            f"Skill name `{name}` exceeds {MAX_SKILL_NAME_CHARS} chars "
                            f"({len(name)} chars; Agent Skills spec limit)."
                        ),
                        path=rel_path,
                        line=1,
                        target=name,
                    )
                )
            parent_dir = (_safe_resolve(skill_path) or skill_path).parent.name
            if (
                skill_path.name.lower() == "skill.md"
                and parent_dir
                and parent_dir not in {".", ""}
                and parent_dir != name
            ):
                findings.append(
                    Finding(
                        rule_id="SKILL_NAME_MISMATCH_DIR",
                        severity=Severity.WARNING,
                        category="skill",
                        message=(
                            f"Skill name `{name}` does not match parent directory "
                            f"`{parent_dir}` (required by agentskills.io spec)."
                        ),
                        path=rel_path,
                        line=1,
                        target=name,
                        suggestion=f"Rename directory to `{name}` or set `name: {parent_dir}`.",
                    )
                )
            dup_key = ("." if cross_server else skill_scope, name)
            if dup_key in seen_names:
                findings.append(
                    Finding(
                        rule_id="SKILL_DUPLICATE_NAME",
                        severity=Severity.ERROR,
                        category="skill",
                        message=(
                            f"Duplicate skill name `{name}` "
                            f"(already declared in {seen_names[dup_key]})."
                        ),
                        path=rel_path,
                        line=1,
                        target=name,
                        suggestion="Ensure every SKILL.md declares a unique `name`.",
                    )
                )
            else:
                seen_names[dup_key] = rel_path

        if "description" not in frontmatter or raw_desc is None:
            findings.append(
                Finding(
                    rule_id="SKILL_MISSING_DESCRIPTION",
                    severity=Severity.ERROR,
                    category="skill",
                    message="Frontmatter is missing required field `description`.",
                    path=rel_path,
                    line=1,
                    target=name or None,
                    suggestion="Describe when the skill should trigger and what it accomplishes.",
                )
            )
        elif not description:
            findings.append(
                Finding(
                    rule_id="SKILL_EMPTY_DESCRIPTION",
                    severity=Severity.ERROR,
                    category="skill",
                    message="Frontmatter field `description` is empty.",
                    path=rel_path,
                    line=1,
                    target=name or None,
                    suggestion="Provide a specific trigger description.",
                )
            )
        else:
            desc_lower = description.lower()
            matched_vague = [p for p in VAGUE_PHRASES if p in desc_lower]
            if len(description) < MIN_DESCRIPTION_CHARS or matched_vague:
                reason = (
                    f"contains generic phrase ({', '.join(matched_vague)})"
                    if matched_vague
                    else f"is too short ({len(description)} chars < {MIN_DESCRIPTION_CHARS})"
                )
                findings.append(
                    Finding(
                        rule_id="SKILL_VAGUE_DESCRIPTION",
                        severity=Severity.WARNING,
                        category="skill",
                        message=f"Skill description {reason}; routing may misfire.",
                        path=rel_path,
                        line=1,
                        target=name or None,
                        suggestion="Specify concrete trigger scenarios, inputs, and exclusions.",
                    )
                )
            if len(description) > MAX_DESCRIPTION_CHARS:
                findings.append(
                    Finding(
                        rule_id="SKILL_DESCRIPTION_TOO_LONG",
                        severity=Severity.WARNING,
                        category="skill",
                        message=(
                            f"Skill description exceeds {MAX_DESCRIPTION_CHARS} chars "
                            f"({len(description)} chars; Agent Skills spec limit)."
                        ),
                        path=rel_path,
                        line=1,
                        target=name or None,
                        suggestion="Condense trigger summary and move details to SKILL.md body.",
                    )
                )

        # Late-2026 optional frontmatter field validation (agentskills.io & Claude Code)
        compat = frontmatter.get("compatibility")
        if compat is not None:
            if not isinstance(compat, str):
                findings.append(
                    Finding(
                        rule_id="SKILL_INVALID_FIELD_TYPE",
                        severity=Severity.WARNING,
                        category="skill",
                        message="Frontmatter field `compatibility` must be a string.",
                        path=rel_path,
                        line=1,
                        target=name or None,
                    )
                )
            elif len(compat) > MAX_COMPATIBILITY_CHARS:
                findings.append(
                    Finding(
                        rule_id="SKILL_COMPATIBILITY_TOO_LONG",
                        severity=Severity.WARNING,
                        category="skill",
                        message=(
                            f"Frontmatter field `compatibility` exceeds {MAX_COMPATIBILITY_CHARS} "
                            f"chars ({len(compat)} chars)."
                        ),
                        path=rel_path,
                        line=1,
                        target=name or None,
                    )
                )
        for bool_field in ("disable-model-invocation", "user-invocable"):
            if bool_field in frontmatter and not isinstance(frontmatter[bool_field], bool):
                findings.append(
                    Finding(
                        rule_id="SKILL_INVALID_FIELD_TYPE",
                        severity=Severity.WARNING,
                        category="skill",
                        message=f"Frontmatter field `{bool_field}` must be a boolean.",
                        path=rel_path,
                        line=1,
                        target=name or None,
                    )
                )
        if "metadata" in frontmatter and not isinstance(frontmatter["metadata"], dict):
            findings.append(
                Finding(
                    rule_id="SKILL_INVALID_FIELD_TYPE",
                    severity=Severity.WARNING,
                    category="skill",
                    message="Frontmatter field `metadata` must be a mapping.",
                    path=rel_path,
                    line=1,
                    target=name or None,
                )
            )

        combined_lower = f"{description}\n{body}".lower()
        if not any(cue in combined_lower for cue in BOUNDARY_CUES):
            findings.append(
                Finding(
                    rule_id="SKILL_MISSING_BOUNDARIES",
                    severity=Severity.INFO,
                    category="skill",
                    message=(
                        "Skill lacks explicit usage or negative boundary rules "
                        "(e.g. 'Do not use for...')."
                    ),
                    path=rel_path,
                    target=name or None,
                    suggestion=(
                        "Add a brief boundary section specifying when NOT to trigger."
                    ),
                )
            )

        if line_count > MAX_SKILL_LINES or char_count > MAX_SKILL_CHARS:
            findings.append(
                Finding(
                    rule_id="SKILL_OVERSIZED",
                    severity=Severity.WARNING,
                    category="skill",
                    message=(
                        f"SKILL.md is oversized ({line_count} lines, {char_count} chars; "
                        f"recommended <= {MAX_SKILL_LINES} lines / {MAX_SKILL_CHARS} chars)."
                    ),
                    path=rel_path,
                    target=name or None,
                    suggestion=(
                        "Split detailed reference material into files under `references/`."
                    ),
                )
            )

        body_start = _body_start_line(text)
        links_with_lines = _extract_relative_links_with_lines(body)
        links = [link for link, _ in links_with_lines]
        for link, rel_line in links_with_lines:
            resolved = _safe_resolve(skill_path.parent / unquote(link))
            if resolved is None or not resolved.exists():
                findings.append(
                    Finding(
                        rule_id="SKILL_BROKEN_LINK",
                        severity=Severity.ERROR,
                        category="skill",
                        message=f"Broken relative link `{link}` (target does not exist).",
                        path=rel_path,
                        line=body_start + rel_line - 1,
                        target=name or None,
                        suggestion="Fix the relative path or commit the referenced asset.",
                        metadata={"detail_key": link},
                    )
                )

        skills.append(
            SkillSpec(
                name=name or skill_path.parent.name,
                description=description,
                path=rel_path,
                body=body,
                frontmatter=frontmatter,
                line_count=line_count,
                char_count=char_count,
                relative_links=links,
                body_start_line=body_start,
                scope=skill_scope,
            )
        )

    return skills, findings
