"""Inline suppression comment parser for SKILL.md, Python, and TS/JS files."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from mcp_skill_gate.models import Finding
from mcp_skill_gate.scanners.c_syntax import (
    LexMode,
    _can_start_regex,
    _skip_regex_literal,
    _skip_string_literal,
)

_TS_JS_SUFFIXES = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"})
_C_STYLE_SUFFIXES = _TS_JS_SUFFIXES | frozenset({".go", ".rs"})
_MD_SUFFIXES = frozenset({".md", ".markdown"})

_RULE_LIST_SPLIT_RE = re.compile(r"[\s,]+")

# Markdown HTML comment directives
_MD_COMMENT_RE = re.compile(r"<!--\s*(.*?)\s*-->")
_MD_ONLY_COMMENT_RE = re.compile(r"^\s*<!--\s*(.*?)\s*-->\s*$")

# Python comment directives (line comment portion)
_PY_DIRECTIVE_RE = re.compile(
    r"#\s*(mcp-skill-gate(?:-disable-next-line|-disable|-enable|-ignore|\s*:\s*ignore)(?:.*))$"
)

# TS/JS comment directives
_JS_LINE_DIRECTIVE_RE = re.compile(
    r"//\s*(mcp-skill-gate(?:-disable-next-line|-disable|-enable|-ignore|\s*:\s*ignore)(?:.*))$"
)
_JS_BLOCK_COMMENT_RE = re.compile(r"/\*\s*(.*?)\s*\*/")

# Generic directive body parser (after stripping comment delimiters)
_TRAILING_REASON = r"(?:\s+--\s+.*)?\s*$"
_IGNORE_BRACKET_RE = re.compile(
    rf"^mcp-skill-gate\s*:\s*ignore(?:\s*\[\s*([^\]]*)\s*\])?{_TRAILING_REASON}",
    re.IGNORECASE,
)
_IGNORE_COLON_RE = re.compile(
    rf"^mcp-skill-gate-ignore(?:\s*:\s*([A-Za-z0-9_*,\s-]+))?{_TRAILING_REASON}",
    re.IGNORECASE,
)
_DISABLE_NEXT_RE = re.compile(
    rf"^mcp-skill-gate-disable-next-line(?:\s+([A-Za-z0-9_*,\s-]+))?{_TRAILING_REASON}",
    re.IGNORECASE,
)
_DISABLE_RE = re.compile(
    rf"^mcp-skill-gate-disable(?:\s+([A-Za-z0-9_*,\s-]+))?{_TRAILING_REASON}",
    re.IGNORECASE,
)
_ENABLE_RE = re.compile(
    rf"^mcp-skill-gate-enable(?:\s+([A-Za-z0-9_*,\s-]+))?{_TRAILING_REASON}",
    re.IGNORECASE,
)
_FRONTMATTER_DELIM_RE = re.compile(r"^---[ \t]*$")
_FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")


def _parse_rules(raw: str | None) -> frozenset[str]:
    if raw is None:
        return frozenset({"*"})
    tokens = [t.strip().upper() for t in _RULE_LIST_SPLIT_RE.split(raw.strip()) if t.strip()]
    if not tokens:
        return frozenset()
    if "*" in tokens:
        return frozenset({"*"})
    return frozenset(tokens)


def _parse_directive(text: str) -> tuple[str, frozenset[str]] | None:
    s = text.strip()
    if not s.lower().startswith("mcp-skill-gate"):
        return None
    m = _IGNORE_BRACKET_RE.match(s)
    if m:
        rules = _parse_rules(m.group(1))
        return ("ignore", rules) if rules else None
    m = _IGNORE_COLON_RE.match(s)
    if m:
        rules = _parse_rules(m.group(1))
        return ("ignore", rules) if rules else None
    m = _DISABLE_NEXT_RE.match(s)
    if m:
        rules = _parse_rules(m.group(1))
        return ("disable-next-line", rules) if rules else None
    m = _DISABLE_RE.match(s)
    if m:
        rules = _parse_rules(m.group(1))
        return ("disable", rules) if rules else None
    m = _ENABLE_RE.match(s)
    if m:
        rules = _parse_rules(m.group(1))
        return ("enable", rules) if rules else None
    return None


@dataclass(slots=True)
class _FileDirectives:
    suffix: str
    lines: list[str] = field(default_factory=list)
    line_ignores: dict[int, set[str]] = field(default_factory=dict)
    # List of (start_line, end_line_inclusive, rules_set)
    ranges: list[tuple[int, int, frozenset[str]]] = field(default_factory=list)
    # Unclosed disables in Markdown cover the whole file including file-level findings
    file_rules: set[str] = field(default_factory=set)
    # Unclosed disables in Python/TS/JS cover line=None findings (e.g. COLLISION_*)
    file_level_rules: set[str] = field(default_factory=set)
    # Closed disable placed immediately after frontmatter covers line 1 / line None only
    frontmatter_rules: set[str] = field(default_factory=set)

    def _matches_set(self, rules: set[str] | frozenset[str], rule_id: str) -> bool:
        return "*" in rules or rule_id in rules

    def _line_matches(self, line_no: int, rule_id: str) -> bool:
        direct = self.line_ignores.get(line_no)
        if direct and self._matches_set(direct, rule_id):
            return True
        for start_l, end_l, rules in self.ranges:
            if start_l <= line_no <= end_l and self._matches_set(rules, rule_id):
                return True
        return False

    def is_ignored(self, rule_id: str, line: int | None) -> bool:
        rid = rule_id.upper()
        if self._matches_set(self.file_rules, rid):
            return True
        if (line is None or line == 1) and self._matches_set(self.frontmatter_rules, rid):
            return True
        if line is None:
            return self._matches_set(self.file_level_rules, rid)
        if self._line_matches(line, rid):
            return True
        # For Python, walk upward across contiguous decorator lines and comments above them
        if self.suffix == ".py" and 1 <= line <= len(self.lines):
            idx = line - 1  # 0-based index of target line
            scan = idx - 1
            while scan >= 0:
                stripped = self.lines[scan].strip()
                if not stripped:
                    break
                if stripped.startswith("@"):
                    if self._line_matches(scan + 1, rid):
                        return True
                    scan -= 1
                    continue
                if stripped.startswith("#"):
                    direct = self.line_ignores.get(scan + 1)
                    if direct and self._matches_set(direct, rid):
                        return True
                    scan -= 1
                    continue
                found_dec = _find_enclosing_decorator_start(self.lines, scan)
                if found_dec is not None:
                    for dec_idx in range(found_dec, scan + 1):
                        if self._line_matches(dec_idx + 1, rid):
                            return True
                    scan = found_dec - 1
                    continue
                break
        # For Rust, walk upward across contiguous attributes/comments, and when line is
        # an attribute (e.g. #[tool(...)]), also check the directly attached `fn` header line.
        if self.suffix == ".rs" and 1 <= line <= len(self.lines):
            idx = line - 1
            scan = idx - 1
            while scan >= 0:
                stripped = self.lines[scan].strip()
                if not stripped:
                    break
                if stripped.startswith(("#[", "///")):
                    if self._line_matches(scan + 1, rid):
                        return True
                    scan -= 1
                    continue
                if stripped.startswith("//"):
                    direct = self.line_ignores.get(scan + 1)
                    if direct and self._matches_set(direct, rid):
                        return True
                    scan -= 1
                    continue
                break
            if self.lines[idx].strip().startswith("#["):
                scan = idx + 1
                while scan < len(self.lines):
                    stripped = self.lines[scan].strip()
                    if not stripped:
                        break
                    if stripped.startswith(("#[", "///")):
                        if self._line_matches(scan + 1, rid):
                            return True
                        scan += 1
                        continue
                    if re.match(r"^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\b", stripped):
                        if self._line_matches(scan + 1, rid):
                            return True
                    break
        return False


def _find_enclosing_decorator_start(lines: list[str], idx: int) -> int | None:
    """If lines[idx] is inside a multi-line decorator call, return the `@` line's 0-based index."""
    # Walk backward looking for an `@` line whose paren balance covers idx.
    for start in range(idx - 1, max(-1, idx - 40), -1):
        stripped = lines[start].strip()
        if not stripped.startswith("@"):
            if stripped.startswith(("def ", "async def ", "class ")):
                return None
            continue
        depth = 0
        for pos in range(start, idx + 1):
            text = lines[pos]
            in_str: str | None = None
            i = 0
            while i < len(text):
                ch = text[i]
                if in_str:
                    if ch == "\\" and i + 1 < len(text):
                        i += 2
                        continue
                    if ch == in_str:
                        in_str = None
                else:
                    if ch == "#":
                        break
                    if ch in ("'", '"'):
                        in_str = ch
                    elif ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                i += 1
        if depth >= 0 and "(" in lines[start]:
            # Check that paren didn't already close strictly before idx
            before_depth = 0
            closed_before = False
            saw_open = False
            for pos in range(start, idx):
                text = lines[pos]
                in_str = None
                i = 0
                while i < len(text):
                    ch = text[i]
                    if in_str:
                        if ch == "\\" and i + 1 < len(text):
                            i += 2
                            continue
                        if ch == in_str:
                            in_str = None
                    else:
                        if ch == "#":
                            break
                        if ch in ("'", '"'):
                            in_str = ch
                        elif ch == "(":
                            saw_open = True
                            before_depth += 1
                        elif ch == ")":
                            before_depth -= 1
                            if saw_open and before_depth == 0:
                                closed_before = True
                    i += 1
            if saw_open and not closed_before:
                return start
        return None
    return None


def _next_non_empty_line(lines: list[str], start_line_1based: int) -> int | None:
    for idx in range(start_line_1based, len(lines)):
        if lines[idx].strip():
            return idx + 1
    return None


_RUST_CHAR_LITERAL_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\r\n])'")


def _extract_code_comment(line: str, marker: str, *, suffix: str = "") -> tuple[str | None, bool]:
    """Return (comment_text, is_comment_only) outside quotes on a single line."""
    in_quote: str | None = None
    i = 0
    n = len(line)
    mlen = len(marker)
    while i < n:
        ch = line[i]
        if in_quote:
            if not (suffix == ".go" and in_quote == "`") and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch == "'" and suffix == ".rs":
            m_char = _RUST_CHAR_LITERAL_RE.match(line, i)
            if m_char:
                i = m_char.end()
                continue
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if line[i : i + mlen] == marker:
            prefix = line[:i].strip()
            return line[i:], (prefix == "")
        i += 1
    return None, False


def _extract_c_style_comments(src: str, mode: LexMode) -> list[tuple[int, str, bool]]:
    """Return (line_no, comment_text, is_comment_only) outside strings, raw strings, and regexes."""
    results: list[tuple[int, str, bool]] = []
    n = len(src)
    i = 0
    line_no = 1
    line_start = 0

    def _is_prefix_blank(pos: int) -> bool:
        return src[line_start:pos].strip() == ""

    while i < n:
        str_end = _skip_string_literal(src, i, mode)
        if str_end != -1:
            segment = src[i:str_end]
            nl_count = segment.count("\n")
            if nl_count:
                line_no += nl_count
                line_start = i + segment.rfind("\n") + 1
            i = str_end
            continue
        ch = src[i]
        if ch == "\n":
            line_no += 1
            i += 1
            line_start = i
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            c_start = i
            c_line = line_no
            comment_only = _is_prefix_blank(c_start)
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            results.append((c_line, src[c_start:i], comment_only))
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            c_start = i
            c_line = line_no
            comment_only_start = _is_prefix_blank(c_start)
            depth = 1
            i += 2
            while i < n and depth > 0:
                c = src[i]
                if c == "\n":
                    line_no += 1
                    i += 1
                    line_start = i
                    continue
                if mode == LexMode.RUST and c == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                    continue
                if c == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                    continue
                i += 1
            end_nl = src.find("\n", i)
            suffix_blank = (src[i:end_nl] if end_nl != -1 else src[i:]).strip() == ""
            results.append((c_line, src[c_start:i], comment_only_start and suffix_blank))
            continue
        if mode == LexMode.TS and ch == "/" and _can_start_regex(src, i):
            r_end = _skip_regex_literal(src, i)
            if r_end != -1:
                i = r_end
                continue
        i += 1
    return results


def _parse_file_directives(path: Path) -> _FileDirectives:
    suffix = path.suffix.lower()
    if suffix not in _MD_SUFFIXES and suffix != ".py" and suffix not in _C_STYLE_SUFFIXES:
        return _FileDirectives(suffix=suffix)
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return _FileDirectives(suffix=suffix)

    normalized = raw.replace("\r\n", "\n")
    lines = normalized.splitlines()
    parsed = _FileDirectives(suffix=suffix, lines=lines)
    # Track open disable blocks: list of (start_line, rules_set)
    open_disables: list[tuple[int, frozenset[str]]] = []

    # Track whether we are right after YAML frontmatter in markdown
    frontmatter_end_line = 0
    if suffix in _MD_SUFFIXES and lines and _FRONTMATTER_DELIM_RE.match(lines[0]):
        for idx in range(1, len(lines)):
            if _FRONTMATTER_DELIM_RE.match(lines[idx]):
                frontmatter_end_line = idx + 1
                break

    def _apply_directive(
        line_no: int,
        kind: str,
        rules: frozenset[str],
        *,
        comment_only: bool,
    ) -> None:
        if kind == "ignore":
            parsed.line_ignores.setdefault(line_no, set()).update(rules)
            if comment_only:
                nxt = _next_non_empty_line(lines, line_no)
                if nxt is not None:
                    parsed.line_ignores.setdefault(nxt, set()).update(rules)
        elif kind == "disable-next-line":
            nxt = _next_non_empty_line(lines, line_no)
            if nxt is not None:
                parsed.line_ignores.setdefault(nxt, set()).update(rules)
        elif kind == "disable":
            open_disables.append((line_no, rules))
        elif kind == "enable":
            remaining: list[tuple[int, frozenset[str]]] = []
            for start_l, active_rules in open_disables:
                if "*" in rules or rules == active_rules:
                    parsed.ranges.append((start_l, line_no, active_rules))
                elif "*" in active_rules:
                    # Enabling specific rule out of wildcard stays simplified: close if exact match
                    remaining.append((start_l, active_rules))
                else:
                    leftover = active_rules - rules
                    if leftover != active_rules:
                        parsed.ranges.append((start_l, line_no, active_rules & rules))
                    if leftover:
                        remaining.append((start_l, leftover))
            open_disables[:] = remaining

    if suffix in _C_STYLE_SUFFIXES:
        lex_mode = (
            LexMode.GO if suffix == ".go" else (LexMode.RUST if suffix == ".rs" else LexMode.TS)
        )
        for line_no, comment, comment_only in _extract_c_style_comments(normalized, lex_mode):
            if comment.startswith("//"):
                m = _JS_LINE_DIRECTIVE_RE.search(comment)
                if m:
                    directive = _parse_directive(m.group(1))
                    if directive:
                        _apply_directive(
                            line_no, directive[0], directive[1], comment_only=comment_only
                        )
            elif comment.startswith("/*"):
                body = comment[2:-2] if comment.endswith("*/") else comment[2:]
                directive = _parse_directive(body.strip())
                if directive:
                    _apply_directive(line_no, directive[0], directive[1], comment_only=comment_only)
    else:
        md_fence: tuple[str, int] | None = None
        for idx, line in enumerate(lines):
            line_no = idx + 1
            if suffix in _MD_SUFFIXES:
                fence_match = _FENCE_OPEN_RE.match(line)
                if md_fence is None:
                    if fence_match:
                        ticks, info = fence_match.group(1), fence_match.group(2)
                        if not (ticks[0] == "`" and "`" in info):
                            md_fence = (ticks[0], len(ticks))
                            continue
                else:
                    fence_char, fence_len = md_fence
                    if (
                        fence_match
                        and fence_match.group(1)[0] == fence_char
                        and len(fence_match.group(1)) >= fence_len
                        and not fence_match.group(2).strip()
                    ):
                        md_fence = None
                    continue
                only_m = _MD_ONLY_COMMENT_RE.match(line)
                if only_m:
                    directive = _parse_directive(only_m.group(1))
                    if directive:
                        _apply_directive(line_no, directive[0], directive[1], comment_only=True)
                        continue
                for m in _MD_COMMENT_RE.finditer(line):
                    directive = _parse_directive(m.group(1))
                    if directive:
                        _apply_directive(line_no, directive[0], directive[1], comment_only=False)
            elif suffix == ".py":
                comment, comment_only = _extract_code_comment(line, "#", suffix=suffix)
                if comment is not None:
                    m = _PY_DIRECTIVE_RE.search(comment)
                    if m:
                        directive = _parse_directive(m.group(1))
                        if directive:
                            _apply_directive(
                                line_no, directive[0], directive[1], comment_only=comment_only
                            )

    total_lines = len(lines)
    for start_l, active_rules in open_disables:
        parsed.ranges.append((start_l, total_lines, active_rules))
        if suffix in _MD_SUFFIXES:
            # Unclosed disable in Markdown covers file-level/frontmatter findings too
            parsed.file_rules.update(active_rules)
        elif suffix == ".py" or suffix in _C_STYLE_SUFFIXES:
            # Unclosed disable in Python/TS/JS also covers line=None findings (e.g. COLLISION_*)
            parsed.file_level_rules.update(active_rules)

    # Also treat a disable placed immediately after frontmatter as covering frontmatter (line 1)
    if suffix in _MD_SUFFIXES and frontmatter_end_line > 0:
        first_body_line = _next_non_empty_line(lines, frontmatter_end_line)
        if first_body_line is not None:
            for start_l, _end_l, active_rules in parsed.ranges:
                if start_l == first_body_line:
                    parsed.frontmatter_rules.update(active_rules)

    return parsed


class InlineIgnoreResolver:
    """Lazily parses and caches inline ignore comments for files with findings."""

    def __init__(self, path_resolver: Callable[[str], Path | None]) -> None:
        self._path_resolver = path_resolver
        self._cache: dict[Path, _FileDirectives] = {}

    def is_ignored(self, finding: Finding) -> bool:
        resolved = self._path_resolver(finding.path)
        if resolved is None:
            return False
        try:
            key = resolved.resolve()
        except (OSError, RuntimeError):
            return False
        if not key.is_file():
            return False
        directives = self._cache.get(key)
        if directives is None:
            directives = _parse_file_directives(key)
            self._cache[key] = directives
        return directives.is_ignored(finding.rule_id, finding.line)
