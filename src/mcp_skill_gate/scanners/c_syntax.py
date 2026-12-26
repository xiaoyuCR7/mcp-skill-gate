"""Shared lexical helpers for C-family MCP source scanners (TS/JS, Go, Rust)."""

from __future__ import annotations

import re
from enum import StrEnum


class LexMode(StrEnum):
    """Language-specific string/comment/literal rules."""

    TS = "ts"
    GO = "go"
    RUST = "rust"


_REGEX_PRECEDING_CHARS = frozenset("([,{;:=!?&|^~+-%<>\n")
_REGEX_PRECEDING_KEYWORDS = frozenset(
    {
        "return",
        "case",
        "throw",
        "in",
        "of",
        "typeof",
        "void",
        "delete",
        "await",
        "yield",
    }
)
_RUST_CHAR_LITERAL_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\r\n])'")


def _can_start_regex(src: str, idx: int) -> bool:
    """Return True if a '/' at src[idx] can lexically start a JS/TS regex literal."""
    j = idx - 1
    saw_newline = False
    while j >= 0 and src[j] in (" ", "\t", "\r", "\n"):
        if src[j] == "\n":
            saw_newline = True
        j -= 1
    if j < 0:
        return True
    prev = src[j]
    # JSX/TSX closing tags (`</Tag>` or `</>`) are never regex literals.
    if (
        prev == "<"
        and j == idx - 1
        and idx + 1 < len(src)
        and (src[idx + 1].isalpha() or src[idx + 1] in ("_", "$", ">"))
    ):
        return False
    if prev in _REGEX_PRECEDING_CHARS:
        return True
    if saw_newline:
        return True
    if prev.isalnum() or prev in ("_", "$"):
        end = j + 1
        while j >= 0 and (src[j].isalnum() or src[j] in ("_", "$")):
            j -= 1
        word = src[j + 1 : end]
        return word in _REGEX_PRECEDING_KEYWORDS
    return False


def _skip_regex_literal(src: str, start: int) -> int:
    """Return index immediately after a JS/TS regex literal starting at start, or -1."""
    n = len(src)
    i = start + 1
    in_class = False
    while i < n:
        c = src[i]
        if c == "\n":
            return -1
        if c == "\\" and i + 1 < n:
            if src[i + 1] == "\n":
                return -1
            i += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            i += 1
            while i < n and src[i].isalpha():
                i += 1
            return i
        i += 1
    return -1


def _match_rust_raw_string_end(src: str, idx: int) -> int:
    """If a Rust raw string (r"...", r#"..."#, br#"..."#, cr#"..."#) starts at idx, return end."""
    n = len(src)
    # Check preceding char so identifier endings like foo_r"..." are ignored.
    if idx > 0 and (src[idx - 1].isalnum() or src[idx - 1] == "_"):
        return -1
    pos = idx
    if pos < n and src[pos] in ("b", "c"):
        pos += 1
    if pos >= n or src[pos] != "r":
        return -1
    pos += 1
    hashes = 0
    while pos < n and src[pos] == "#":
        hashes += 1
        pos += 1
    if pos >= n or src[pos] != '"':
        return -1
    close_seq = '"' + ("#" * hashes)
    end = src.find(close_seq, pos + 1)
    return (end + len(close_seq)) if end != -1 else n


def _skip_string_literal(src: str, idx: int, mode: LexMode) -> int:
    """If a string or char literal starts at idx for mode, return index after it, else -1."""
    n = len(src)
    ch = src[idx]
    if mode == LexMode.RUST:
        if ch in ("r", "b", "c"):
            raw_end = _match_rust_raw_string_end(src, idx)
            if raw_end != -1:
                return raw_end
            if ch in ("b", "c") and idx + 1 < n and src[idx + 1] == '"':
                if idx > 0 and (src[idx - 1].isalnum() or src[idx - 1] == "_"):
                    return -1
                return _skip_quoted(src, idx + 1, '"', allow_escape=True)
            return -1
        if ch == '"':
            return _skip_quoted(src, idx, '"', allow_escape=True)
        if ch == "'":
            # Only treat genuine char literals as quoted; leave lifetimes ('a, 'static) untouched.
            m = _RUST_CHAR_LITERAL_RE.match(src, idx)
            return m.end() if m else -1
        return -1

    if mode == LexMode.GO:
        if ch == "`":
            return _skip_quoted(src, idx, "`", allow_escape=False)
        if ch in ('"', "'"):
            return _skip_quoted(src, idx, ch, allow_escape=True)
        return -1

    # LexMode.TS
    if ch in ("'", '"', "`"):
        return _skip_quoted(src, idx, ch, allow_escape=True)
    return -1


def _skip_quoted(src: str, start: int, quote: str, *, allow_escape: bool) -> int:
    n = len(src)
    i = start + 1
    while i < n:
        c = src[i]
        if allow_escape and c == "\\" and i + 1 < n:
            i += 2
            continue
        i += 1
        if c == quote:
            return i
    return n


def mask_c_comments(src: str, *, mode: LexMode = LexMode.TS) -> str:
    """Replace // and /* */ comments with spaces while preserving line numbers and literals."""
    out: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        str_end = _skip_string_literal(src, i, mode)
        if str_end != -1:
            out.append(src[i:str_end])
            i = str_end
            continue

        ch = src[i]
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment (nested in Rust)
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                c = src[i]
                if mode == LexMode.RUST and c == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                    continue
                if c == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        # Regex literal (TS/JS only)
        if mode == LexMode.TS and ch == "/" and _can_start_regex(src, i):
            end = _skip_regex_literal(src, i)
            if end != -1:
                out.append(src[i:end])
                i = end
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def mask_c_strings(src: str, *, mode: LexMode = LexMode.TS) -> str:
    """Replace string/char literals with spaces while preserving offsets and newlines."""
    out: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        str_end = _skip_string_literal(src, i, mode)
        if str_end != -1:
            segment = src[i:str_end]
            out.append("".join("\n" if ch == "\n" else " " for ch in segment))
            i = str_end
            continue
        ch = src[i]
        if mode == LexMode.TS and ch == "/" and _can_start_regex(src, i):
            end = _skip_regex_literal(src, i)
            if end != -1:
                out.append(src[i:end])
                i = end
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def find_matching(
    src: str,
    open_idx: int,
    open_ch: str,
    close_ch: str,
    *,
    mode: LexMode = LexMode.TS,
) -> int:
    """Find matching closing delimiter starting at open_idx, ignoring strings and regexes."""
    depth = 0
    n = len(src)
    i = open_idx
    while i < n:
        str_end = _skip_string_literal(src, i, mode)
        if str_end != -1:
            i = str_end
            continue
        ch = src[i]
        if mode == LexMode.TS and ch == "/" and _can_start_regex(src, i):
            end = _skip_regex_literal(src, i)
            if end != -1:
                i = end
                continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def split_top_level(text: str, sep: str = ",", *, mode: LexMode = LexMode.TS) -> list[str]:
    """Split text on sep at depth 0, respecting strings, nested delimiters, and TS regexes."""
    parts: list[str] = []
    start = 0
    depth_paren = 0
    depth_brace = 0
    depth_bracket = 0
    n = len(text)
    i = 0
    while i < n:
        str_end = _skip_string_literal(text, i, mode)
        if str_end != -1:
            i = str_end
            continue
        ch = text[i]
        if mode == LexMode.TS and ch == "/" and _can_start_regex(text, i):
            end = _skip_regex_literal(text, i)
            if end != -1:
                i = end
                continue
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif ch == sep and depth_paren == 0 and depth_brace == 0 and depth_bracket == 0:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts
