"""Zero-dependency Go MCP tool extractor (modelcontextprotocol/go-sdk & mark3labs/mcp-go)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_skill_gate.config import path_is_ignored
from mcp_skill_gate.models import Finding, Severity, ToolSpec
from mcp_skill_gate.scanners.base import (
    ANNOTATION_HINT_ALIASES,
    IGNORED_DIRS,
    MAX_SOURCE_BYTES,
    TEST_FIXTURE_DIRS,
    ScanResult,
    display_path,
    iter_source_files,
    line_of,
    read_text_safe,
)
from mcp_skill_gate.scanners.c_syntax import (
    LexMode,
    find_matching,
    mask_c_comments,
    mask_c_strings,
    split_top_level,
)

GO_IGNORED_DIRS = IGNORED_DIRS | frozenset({"vendor", "testdata"})
_GO_FILTER_RE = re.compile(
    r"\b(?:mcp|mcpgrafana|AddTool|NewTool|NewToolWithRawSchema|NewToolWithSchemaOptions|"
    r"MustTool|NewSSEServer|NewSSEHandler|SSEHandler)\b|"
    r"modelcontextprotocol/go-sdk|mark3labs/mcp-go|mcp-grafana"
)
_GO_GENERATED_RE = re.compile(r"^//\s*Code generated .* DO NOT EDIT\.", re.MULTILINE)
_GO_SSE_CALL_RE = re.compile(r"\b(?:NewSSEServer|NewSSEHandler)\s*\(")
_GO_SSE_HANDLER_RE = re.compile(r"&\s*[A-Za-z0-9_.]*SSEHandler\b")
_GO_DEF_SSE_RE = re.compile(r"\bfunc\s+(?:NewSSEServer|NewSSEHandler)\s*\(")

_GO_PACKAGE_RE = re.compile(r"(?:^|\n)[ \t]*package\s+([A-Za-z_][A-Za-z0-9_]*)")
_GO_IMPORT_SINGLE_RE = re.compile(
    r'(?:^|\n)[ \t]*import\s+(?:([A-Za-z_][A-Za-z0-9_]*|\.)\s+)?"([^"\n]+)"'
)
_GO_IMPORT_BLOCK_RE = re.compile(r"(?:^|\n)[ \t]*import\s*\(")
_GO_IMPORT_ENTRY_RE = re.compile(
    r'^[ \t]*(?:([A-Za-z_][A-Za-z0-9_]*|\.)\s+)?"([^"\n]+)"',
    re.MULTILINE,
)
_GO_TYPE_ALIAS_RE = re.compile(
    r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\[[^\]]*\])?\s*(?:=\s*)?"
    r"(\*?[A-Za-z_][A-Za-z0-9_.]*)[ \t]*(?:$|[;\n])"
)
_GO_TYPE_KEYWORDS = frozenset({"struct", "interface", "func", "chan", "map"})
_GO_PRIMITIVE_NAMES = frozenset(
    {
        "string",
        "bool",
        "any",
        "error",
        "byte",
        "rune",
        "uintptr",
        "int",
        "int8",
        "int16",
        "int32",
        "int64",
        "uint",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "float32",
        "float64",
        "complex64",
        "complex128",
    }
)
_GO_CONST_LINE_RE = re.compile(
    r"\b(?:const|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:[A-Za-z0-9_.*\[\]]+\s*)?=\s*([^\n]+)"
)
_GO_SHORT_VAR_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:=\s*([^\n]+)")
_GO_CONST_BLOCK_RE = re.compile(r"\bconst\s*\(")
_GO_STRUCT_RE = re.compile(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct\s*\{")
_GO_FUNC_RE = re.compile(
    r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*\("
)
_GO_ADD_TOOL_RE = re.compile(r"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?AddTool\s*(?:\[|\()")
_GO_NEW_TOOL_RE = re.compile(r"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?NewTool\s*(?:\[|\()")
_GO_MUST_TOOL_RE = re.compile(r"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?MustTool\s*(?:\[|\()")
_GO_NEW_TOOL_RAW_RE = re.compile(r"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?NewToolWithRawSchema\s*\(")
_GO_TOOL_VAR_RE = re.compile(
    r"\b(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*&?\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?Tool\s*\{"
)
_GO_QUAL_TOOL_LIT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\.Tool\s*\{")
_GO_FUNC_DEF_PREFIX_RE = re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?$")
_GO_I18N_FN_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_.]*\.)?(?:t|tr|translate|i18n|localize)\s*\(")
_GO_ESCAPE_RE = re.compile(
    r"\\(?:(U[0-9a-fA-F]{8})|(u[0-9a-fA-F]{4})|(x[0-9a-fA-F]{2})|([nrtabfv\\\"']))"
)
_GO_SIMPLE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "\\": "\\",
    '"': '"',
    "'": "'",
}
_GO_TAG_KV_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*):"([^"]*)"')
_GO_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_GO_JSONSCHEMA_KEYS = frozenset(
    {
        "description",
        "enum",
        "default",
        "title",
        "minimum",
        "maximum",
        "pattern",
        "format",
        "example",
        "required",
    }
)
_GO_INT_TYPES = frozenset(
    {
        "int",
        "int8",
        "int16",
        "int32",
        "int64",
        "uint",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "uintptr",
        "byte",
        "rune",
    }
)
_GO_FLOAT_TYPES = frozenset({"float32", "float64"})
_GO_OPTION_TYPE_MAP = {
    "WithString": "string",
    "WithNumber": "number",
    "WithInteger": "integer",
    "WithBoolean": "boolean",
    "WithArray": "array",
    "WithObject": "object",
}
_GO_OPTION_ANNOTATION_MAP = {
    "WithReadOnlyHintAnnotation": "readOnlyHint",
    "WithDestructiveHintAnnotation": "destructiveHint",
    "WithIdempotentHintAnnotation": "idempotentHint",
    "WithOpenWorldHintAnnotation": "openWorldHint",
}
_MAX_PARSE_DEPTH = 32
_GO_PTR_HELPERS = ("mcp.Ptr", "jsonschema.Ptr", "ptr", "boolPtr", "BoolPtr", "ptrTo", "toPtr")


@dataclass
class _GoFileInfo:
    path: Path
    rel_path: str
    pkg_dir: str
    pkg_name: str
    clean: str
    code_only: str
    imports: dict[str, str]
    str_consts: dict[str, str]
    bool_consts: dict[str, bool]
    raw_structs: dict[str, tuple[dict[str, Any], list[str]]]
    type_aliases: dict[str, str]
    funcs: dict[str, tuple[str | None, str | None]]
    tool_vars: dict[str, tuple[str, tuple[int, int]]]
    raw_schema_vars: list[tuple[str, str, str | None, str]]
    has_mcp_signals: bool


@dataclass
class _GoPkgContext:
    str_consts: dict[str, str] = field(default_factory=dict)
    bool_consts: dict[str, bool] = field(default_factory=dict)
    structs: dict[str, dict[str, Any]] = field(default_factory=dict)
    funcs: dict[str, tuple[str | None, str | None]] = field(default_factory=dict)
    tool_vars: dict[str, tuple[str, tuple[int, int]]] = field(default_factory=dict)
    schema_vars: dict[str, dict[str, Any]] = field(default_factory=dict)
    mcp_pkg_aliases: frozenset[str] = field(default_factory=lambda: frozenset({"mcp"}))
    resolve_type: Callable[[str | None], dict[str, Any] | None] | None = None


def _is_skipped_go_file(path: Path) -> bool:
    return path.name.lower().endswith("_test.go")


def iter_go_files(root: Path) -> list[Path]:
    """Safely walk Go source files without following symlinks."""
    return iter_source_files(
        root,
        ".go",
        ignored_dirs=GO_IGNORED_DIRS,
        test_dirs=TEST_FIXTURE_DIRS,
        skip_file=_is_skipped_go_file,
    )


def _unescape_go_string(raw: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            cp = int(match.group(1)[1:], 16)
            return (
                chr(cp)
                if (0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF))
                else match.group(0)
            )
        if match.group(2):
            cp = int(match.group(2)[1:], 16)
            return chr(cp) if not (0xD800 <= cp <= 0xDFFF) else match.group(0)
        if match.group(3):
            return chr(int(match.group(3)[1:], 16))
        return _GO_SIMPLE_ESCAPES.get(match.group(4), match.group(0))

    return _GO_ESCAPE_RE.sub(_repl, raw)


def _eval_go_str(
    expr: str, str_consts: dict[str, str] | None = None, *, _depth: int = 0
) -> str | None:
    if _depth >= _MAX_PARSE_DEPTH:
        return None
    s = expr.strip()
    if not s:
        return None
    if s.startswith("string(") and s.endswith(")"):
        return _eval_go_str(s[7:-1], str_consts, _depth=_depth + 1)
    if str_consts and _GO_IDENT_RE.fullmatch(s):
        return str_consts.get(s)
    parts = split_top_level(s, sep="+", mode=LexMode.GO)
    if len(parts) > 1:
        out: list[str] = []
        for part in parts:
            val = _eval_go_str(part, str_consts, _depth=_depth + 1)
            if val is None:
                return None
            out.append(val)
        return "".join(out)
    m_i18n = _GO_I18N_FN_RE.match(s)
    if m_i18n:
        open_idx = m_i18n.end() - 1
        close_idx = find_matching(s, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == len(s) - 1:
            args = split_top_level(s[open_idx + 1 : close_idx], sep=",", mode=LexMode.GO)
            if len(args) >= 2:
                kval = _eval_go_str(args[0], str_consts, _depth=_depth + 1)
                dval = _eval_go_str(args[1], str_consts, _depth=_depth + 1)
                if kval is not None and dval is not None:
                    return dval
    if len(s) >= 2 and s[0] == "`" and s[-1] == "`":
        return s[1:-1]
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return _unescape_go_string(s[1:-1])
    return None


def _eval_go_bool(
    expr: str, bool_consts: dict[str, bool] | None = None, *, _depth: int = 0
) -> bool | None:
    if _depth >= _MAX_PARSE_DEPTH:
        return None
    s = expr.strip()
    if not s:
        return None
    if s == "true":
        return True
    if s == "false":
        return False
    if s.startswith("&"):
        return _eval_go_bool(s[1:], bool_consts, _depth=_depth + 1)
    if bool_consts and _GO_IDENT_RE.fullmatch(s):
        return bool_consts.get(s)
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_.]*)\s*\((.*)\)$", s, re.DOTALL)
    if m and (m.group(1) in _GO_PTR_HELPERS or m.group(1).lower().endswith("ptr")):
        return _eval_go_bool(m.group(2), bool_consts, _depth=_depth + 1)
    return None


def _eval_go_number(expr: str) -> int | float | None:
    s = expr.strip()
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    return None


def _split_unescaped_commas(text: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] == ",":
            cur.append(",")
            i += 2
            continue
        if ch == ",":
            parts.append("".join(cur))
            cur.clear()
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def _extract_go_package(code_only: str) -> str:
    m = _GO_PACKAGE_RE.search(code_only)
    return m.group(1) if m else ""


def _default_import_alias(import_path: str) -> str:
    parts = [p for p in import_path.strip("/").split("/") if p]
    if not parts:
        return ""
    last = parts[-1]
    if len(parts) >= 2 and re.fullmatch(r"v\d+", last):
        last = parts[-2]
    return last


def _extract_go_imports(clean: str, code_only: str) -> dict[str, str]:
    imports: dict[str, str] = {}
    for m in _GO_IMPORT_SINGLE_RE.finditer(clean):
        alias_raw, path = m.group(1), m.group(2).strip()
        if alias_raw in ("_", ".") or not path:
            continue
        alias = alias_raw or _default_import_alias(path)
        if alias:
            imports[alias] = path
    for m in _GO_IMPORT_BLOCK_RE.finditer(code_only):
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == -1:
            continue
        block = clean[open_idx + 1 : close_idx]
        for em in _GO_IMPORT_ENTRY_RE.finditer(block):
            alias_raw, path = em.group(1), em.group(2).strip()
            if alias_raw in ("_", ".") or not path:
                continue
            alias = alias_raw or _default_import_alias(path)
            if alias:
                imports[alias] = path
    return imports


def _parse_go_struct_fields(
    body: str,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    props, req, _embedded = _parse_go_struct_fields_ext(body)
    return props, req


def _parse_go_struct_fields_ext(
    body: str,
) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    properties: dict[str, dict[str, Any]] = {}
    required: list[str] = []
    embedded: list[str] = []
    lines = body.splitlines()
    idx = 0
    n_lines = len(lines)
    while idx < n_lines:
        raw_line = lines[idx]
        idx += 1
        line = raw_line.strip()
        if not line:
            continue

        # Handle nested inline `struct { ... } `tag`` without leaking inner fields.
        if re.search(r"\bstruct\s*\{", line):
            open_brace = line.find("{")
            depth = 0
            combined = line
            pos = open_brace
            while True:
                while pos < len(combined):
                    if combined[pos] == "{":
                        depth += 1
                    elif combined[pos] == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    pos += 1
                if depth == 0 or idx >= n_lines:
                    break
                next_l = lines[idx].strip()
                idx += 1
                pos = len(combined) + 1
                combined = combined + "\n" + next_l
            if depth == 0:
                prefix = combined[:open_brace].strip()
                suffix = combined[pos + 1 :].strip()
                line = f"{prefix} struct{{}} {suffix}".strip()

        tag_text = ""
        if line.endswith("`"):
            tag_start = line.rfind("`", 0, len(line) - 1)
            if tag_start != -1:
                tag_text = line[tag_start + 1 : -1]
                line = line[:tag_start].strip()
        tokens = line.split(None, 1)
        if len(tokens) < 2:
            if len(tokens) == 1:
                tags = dict(_GO_TAG_KV_RE.findall(tag_text))
                json_tag = tags.get("json", "")
                if json_tag == "-":
                    continue
                json_parts = [p.strip() for p in json_tag.split(",")] if json_tag else []
                cand = tokens[0].strip().lstrip("*").strip()
                if (
                    cand
                    and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", cand)
                    and cand not in _GO_PRIMITIVE_NAMES
                    and not (json_parts and json_parts[0])
                ):
                    embedded.append(cand)
            continue
        raw_names, go_type = tokens[0].strip(), tokens[1].strip()
        # Handle multi-name field declarations like `A, B string`.
        while "," in line and raw_names.endswith(","):
            more = go_type.split(None, 1)
            if len(more) < 2:
                break
            raw_names = f"{raw_names} {more[0].strip()}"
            go_type = more[1].strip()
        field_names = [fn.strip() for fn in raw_names.split(",") if fn.strip()]
        if not field_names:
            continue
        tags = dict(_GO_TAG_KV_RE.findall(tag_text))
        json_tag = tags.get("json", "")
        if json_tag == "-":
            continue
        json_parts = [p.strip() for p in json_tag.split(",")] if json_tag else []
        omitempty = "omitempty" in json_parts[1:] or "omitzero" in json_parts[1:]
        is_ptr = go_type.startswith("*")
        json_type = _map_go_type(go_type)

        desc = tags.get("jsonschema_description", "").strip()
        enum_vals: list[str] = []
        tag_required = False
        js_tag = tags.get("jsonschema", "").strip()
        if js_tag:
            pieces = _split_unescaped_commas(js_tag)
            has_known_kv = False
            for piece in pieces:
                part = piece.strip()
                if part == "required":
                    has_known_kv = True
                elif "=" in part:
                    key = part.split("=", 1)[0].strip().lower()
                    if key in _GO_JSONSCHEMA_KEYS:
                        has_known_kv = True
            if has_known_kv:
                for piece in pieces:
                    part = piece.strip()
                    if part == "required":
                        tag_required = True
                    elif part.startswith("description=") and not desc:
                        desc = part.split("=", 1)[1].strip()
                    elif part.startswith("enum="):
                        raw_enum = part.split("=", 1)[1].strip()
                        for e in raw_enum.split("|"):
                            es = e.strip()
                            if es and es not in enum_vals:
                                enum_vals.append(es)
            elif not desc:
                desc = js_tag

        for idx_f, field_name in enumerate(field_names):
            if not field_name or not field_name[0].isupper():
                continue
            prop_name = (
                json_parts[0] if (idx_f == 0 and json_parts and json_parts[0]) else field_name
            )
            prop: dict[str, Any] = {}
            if json_type is not None:
                prop["type"] = json_type
            if desc:
                prop["description"] = desc
            if enum_vals:
                prop["enum"] = list(enum_vals)
            properties[prop_name] = prop
            if tag_required or (not is_ptr and not omitempty):
                if prop_name not in required:
                    required.append(prop_name)
    return properties, required, embedded


def _map_go_type(go_type: str) -> str | None:
    t = go_type.strip()
    while t.startswith("*"):
        t = t[1:].strip()
    if not t:
        return None
    if t in ("any", "interface{}"):
        return None
    if t.startswith("[]"):
        return "array"
    if t.startswith("map["):
        return "object"
    base = t.rsplit(".", 1)[-1]
    if base == "string":
        return "string"
    if base == "bool":
        return "boolean"
    if base in _GO_INT_TYPES:
        return "integer"
    if base in _GO_FLOAT_TYPES:
        return "number"
    if t == "time.Time":
        return "string"
    if base.startswith("struct"):
        return "object"
    return "object"


def _expand_multiline_backtick(src: str, rhs_start: int, rhs_text: str) -> str:
    s = rhs_text.lstrip()
    if not s.startswith("`"):
        return rhs_text
    tick_idx = src.find("`", rhs_start)
    if tick_idx == -1:
        return rhs_text
    close_tick = src.find("`", tick_idx + 1)
    if close_tick == -1:
        return rhs_text
    return src[tick_idx : close_tick + 1]


def _collect_go_raw_schema_vars(
    clean: str, code_only: str
) -> list[tuple[str, str, str | None, str]]:
    """Collect raw schema variable definitions, including wrapper-wrapped Schema literals."""
    items: list[tuple[str, str, str | None, str]] = []
    for m in re.finditer(
        r"\b([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*_?\w+)?\s*(?::=|=)\s*"
        r"(jsonschema\.For\s*\[([^\]]+)\]|"
        r"json\.RawMessage\s*\(|"
        r"&?\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?Schema\s*\{|"
        r"map\[string\](?:any|interface\{\})\s*\{|"
        r"[A-Za-z_][A-Za-z0-9_.]*\s*\(\s*&?\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?Schema\s*\{)",
        code_only,
    ):
        vname = m.group(1)
        rhs_start = m.start(2)
        gen_type = m.group(3)
        if gen_type:
            items.append((vname, "for", gen_type.strip(), ""))
            continue
        match_txt = m.group(2)
        if match_txt.endswith("("):
            o_idx = m.end() - 1
            c_idx = find_matching(clean, o_idx, "(", ")", mode=LexMode.GO)
            if c_idx != -1:
                items.append((vname, "raw", None, clean[rhs_start : c_idx + 1]))
        elif match_txt.endswith("{"):
            o_idx = m.end() - 1
            c_idx = find_matching(clean, o_idx, "{", "}", mode=LexMode.GO)
            if c_idx != -1:
                if "(" in match_txt:
                    inner_brace = clean.find("{", clean.find("(", rhs_start))
                    if inner_brace != -1:
                        inner_close = find_matching(clean, inner_brace, "{", "}", mode=LexMode.GO)
                        if inner_close != -1:
                            items.append(
                                (vname, "expr", None, clean[inner_brace : inner_close + 1])
                            )
                            continue
                items.append((vname, "expr", None, clean[rhs_start : c_idx + 1]))
    return items


def _collect_go_file_facts(
    fpath: Path,
    rel_path: str,
    clean: str,
    code_only: str,
    *,
    pkg_dir: str,
    has_mcp_signals: bool,
) -> _GoFileInfo:
    pkg_name = _extract_go_package(code_only)
    imports = _extract_go_imports(clean, code_only)
    str_consts: dict[str, str] = {}
    bool_consts: dict[str, bool] = {}

    def _record_assign(name: str, rhs: str) -> None:
        val = rhs.strip().rstrip(";").strip()
        sval = _eval_go_str(val, str_consts)
        if sval is not None:
            str_consts.setdefault(name, sval)
            return
        bval = _eval_go_bool(val, bool_consts)
        if bval is not None:
            bool_consts.setdefault(name, bval)

    for m in _GO_CONST_LINE_RE.finditer(clean):
        rhs = _expand_multiline_backtick(clean, m.start(2), m.group(2))
        _record_assign(m.group(1), rhs)
    for m in _GO_SHORT_VAR_RE.finditer(clean):
        rhs = _expand_multiline_backtick(clean, m.start(2), m.group(2))
        _record_assign(m.group(1), rhs)
    for m in _GO_CONST_BLOCK_RE.finditer(code_only):
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == -1:
            continue
        block = clean[open_idx + 1 : close_idx]
        for assign_m in re.finditer(
            r"^[ \t]*([A-Za-z_][A-Za-z0-9_]*)\s*(?:[A-Za-z0-9_.*\[\]]+\s*)?=\s*([^\n]+)",
            block,
            re.MULTILINE,
        ):
            rhs = _expand_multiline_backtick(block, assign_m.start(2), assign_m.group(2))
            _record_assign(assign_m.group(1), rhs)

    raw_structs: dict[str, tuple[dict[str, Any], list[str]]] = {}
    for m in _GO_STRUCT_RE.finditer(code_only):
        name = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "{", "}", mode=LexMode.GO)
        if close_idx == -1:
            continue
        body = clean[open_idx + 1 : close_idx]
        props, req, embedded = _parse_go_struct_fields_ext(body)
        schema = {
            "type": "object",
            "properties": props,
            "required": req,
        }
        raw_structs[name] = (schema, embedded)

    type_aliases: dict[str, str] = {}
    for m in _GO_TYPE_ALIAS_RE.finditer(code_only):
        alias_name, target_name = m.group(1), m.group(2).strip().lstrip("*").strip()
        target_base = target_name.rsplit(".", 1)[-1]
        if target_base in _GO_TYPE_KEYWORDS or target_name == alias_name:
            continue
        type_aliases.setdefault(alias_name, target_name)

    funcs: dict[str, tuple[str | None, str | None]] = {}
    for m in _GO_FUNC_RE.finditer(code_only):
        fname = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == -1:
            continue
        params_text = clean[open_idx + 1 : close_idx]
        in_type, out_type = _parse_go_handler_sig(clean, close_idx, params_text)
        if in_type or out_type:
            funcs.setdefault(fname, (in_type, out_type))
    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*func\s*\(", code_only):
        fname = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == -1:
            continue
        params_text = clean[open_idx + 1 : close_idx]
        in_type, out_type = _parse_go_handler_sig(clean, close_idx, params_text)
        if in_type or out_type:
            funcs.setdefault(fname, (in_type, out_type))

    tool_vars: dict[str, tuple[str, tuple[int, int]]] = {}
    for m in _GO_TOOL_VAR_RE.finditer(code_only):
        var_name = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "{", "}", mode=LexMode.GO)
        if close_idx != -1:
            tool_vars.setdefault(var_name, (clean[open_idx : close_idx + 1], (open_idx, close_idx)))

    raw_schema_vars = _collect_go_raw_schema_vars(clean, code_only)
    return _GoFileInfo(
        path=fpath,
        rel_path=rel_path,
        pkg_dir=pkg_dir,
        pkg_name=pkg_name,
        clean=clean,
        code_only=code_only,
        imports=imports,
        str_consts=str_consts,
        bool_consts=bool_consts,
        raw_structs=raw_structs,
        type_aliases=type_aliases,
        funcs=funcs,
        tool_vars=tool_vars,
        raw_schema_vars=raw_schema_vars,
        has_mcp_signals=has_mcp_signals,
    )


def _merge_embedded_go_schema(
    base_schema: dict[str, Any],
    embedded_names: list[str],
    resolve_fn: Callable[[str, frozenset[str], int], dict[str, Any] | None],
    visited: frozenset[str],
    depth: int,
) -> dict[str, Any]:
    if not embedded_names or depth >= _MAX_PARSE_DEPTH:
        return json.loads(json.dumps(base_schema))
    props: dict[str, Any] = {}
    req: list[str] = []
    for emb in embedded_names:
        sub = resolve_fn(emb, visited, depth + 1)
        if isinstance(sub, dict):
            sub_props = sub.get("properties")
            if isinstance(sub_props, dict):
                for pk, pv in sub_props.items():
                    props.setdefault(pk, pv)
            for rk in sub.get("required") or []:
                if rk not in req:
                    req.append(rk)
    own_props = base_schema.get("properties") or {}
    props.update(json.loads(json.dumps(own_props)))
    for rk in base_schema.get("required") or []:
        if rk not in req:
            req.append(rk)
    return {"type": "object", "properties": props, "required": req}


def _mcp_aliases_from_imports(imports: dict[str, str]) -> frozenset[str]:
    aliases = {"mcp"}
    for alias, path in imports.items():
        if "modelcontextprotocol/go-sdk" in path or "mark3labs/mcp-go" in path:
            aliases.add(alias)
    return frozenset(aliases)


def _resolve_raw_schema_vars(
    raw_items: list[tuple[str, str, str | None, str]],
    str_consts: dict[str, str],
    structs: dict[str, dict[str, Any]],
    resolve_type: Callable[[str | None], dict[str, Any] | None],
) -> dict[str, dict[str, Any]]:
    schema_vars: dict[str, dict[str, Any]] = {}
    for vname, kind, gen_type, body in raw_items:
        if kind == "for":
            sch = resolve_type(gen_type)
            if sch is not None:
                schema_vars.setdefault(vname, sch)
        elif kind == "raw":
            parsed = _parse_go_raw_schema(body, str_consts)
            if parsed is not None:
                schema_vars.setdefault(vname, parsed)
        elif kind == "expr":
            parsed = _parse_go_schema_expr(body, str_consts, structs)
            if parsed is not None:
                schema_vars.setdefault(vname, parsed)
    return schema_vars


def _collect_go_context(clean: str, code_only: str) -> _GoPkgContext:
    info = _collect_go_file_facts(
        Path("inline.go"),
        "inline.go",
        clean,
        code_only,
        pkg_dir="",
        has_mcp_signals=True,
    )

    def _resolve_local(
        type_name: str, visited: frozenset[str], depth: int
    ) -> dict[str, Any] | None:
        if depth >= _MAX_PARSE_DEPTH:
            return None
        cleaned = type_name.strip().lstrip("*").strip()
        short = cleaned.rsplit(".", 1)[-1]
        if not short or short in visited:
            return None
        next_vis = visited | {short}
        if short in info.raw_structs:
            base, embedded = info.raw_structs[short]
            return _merge_embedded_go_schema(base, embedded, _resolve_local, next_vis, depth)
        alias_target = info.type_aliases.get(short)
        if alias_target:
            return _resolve_local(alias_target, next_vis, depth + 1)
        return None

    structs: dict[str, dict[str, Any]] = {}
    for sname in info.raw_structs:
        resolved = _resolve_local(sname, frozenset(), 0)
        if resolved is not None:
            structs[sname] = resolved
    for aname, target in info.type_aliases.items():
        resolved = _resolve_local(target, frozenset({aname}), 0)
        if resolved is not None:
            structs.setdefault(aname, resolved)

    def _resolve_type(type_name: str | None) -> dict[str, Any] | None:
        if not type_name:
            return None
        sch = _schema_from_go_type(type_name, structs)
        if sch is not None:
            return sch
        return _resolve_local(type_name, frozenset(), 0)

    schema_vars = _resolve_raw_schema_vars(
        info.raw_schema_vars, info.str_consts, structs, _resolve_type
    )
    return _GoPkgContext(
        str_consts=info.str_consts,
        bool_consts=info.bool_consts,
        structs=structs,
        funcs=info.funcs,
        tool_vars=info.tool_vars,
        schema_vars=schema_vars,
        mcp_pkg_aliases=_mcp_aliases_from_imports(info.imports),
        resolve_type=_resolve_type,
    )


def _parse_go_handler_sig(
    src: str, params_close_idx: int, params_text: str
) -> tuple[str | None, str | None]:
    params = split_top_level(params_text, sep=",", mode=LexMode.GO)
    in_type: str | None = None
    req_idx = next((idx for idx, p in enumerate(params) if "CallToolRequest" in p), None)
    if req_idx is not None and req_idx + 1 < len(params):
        in_type = _extract_param_type(params[req_idx + 1])
    elif len(params) >= 3:
        in_type = _extract_param_type(params[2])
    elif len(params) == 2 and "Context" in params[0] and "CallToolRequest" not in params[1]:
        in_type = _extract_param_type(params[1])
    rest = src[params_close_idx + 1 :].lstrip()
    out_type: str | None = None
    if rest.startswith("("):
        ret_close = find_matching(rest, 0, "(", ")", mode=LexMode.GO)
        if ret_close != -1:
            rets = split_top_level(rest[1:ret_close], sep=",", mode=LexMode.GO)
            if len(rets) >= 3:
                out_type = _extract_param_type(rets[1])
            elif len(rets) == 2 and rets[1].strip() == "error" and "CallToolResult" not in rets[0]:
                out_type = _extract_param_type(rets[0])
    return in_type, out_type


def _extract_param_type(param: str) -> str | None:
    p = param.strip()
    if not p:
        return None
    parts = p.split()
    type_str = parts[-1] if len(parts) >= 2 else parts[0]
    type_str = type_str.lstrip("*").strip()
    return type_str or None


def _schema_from_go_type(
    type_name: str | None,
    structs: dict[str, dict[str, Any]],
    *,
    resolve_type: Callable[[str | None], dict[str, Any] | None] | None = None,
    for_output: bool = False,
) -> dict[str, Any] | None:
    if not type_name:
        return None
    cleaned = type_name.strip().lstrip("*").strip()
    if not cleaned or cleaned in ("any", "interface{}"):
        return None
    if re.fullmatch(r"struct\s*\{\s*\}", cleaned):
        return {"type": "object", "properties": {}, "additionalProperties": False}
    if cleaned.startswith("[]"):
        return None if for_output else {"type": "array"}
    if resolve_type is not None:
        resolved = resolve_type(cleaned)
        if resolved is not None:
            return json.loads(json.dumps(resolved))
    short = cleaned.rsplit(".", 1)[-1]
    if short in structs:
        return json.loads(json.dumps(structs[short]))
    return None


def _extract_go_struct_fields_map(obj_lit: str) -> dict[str, str]:
    body = obj_lit.strip()
    if body.startswith("{") and body.endswith("}"):
        body = body[1:-1]
    fields: dict[str, str] = {}
    for entry in split_top_level(body, sep=",", mode=LexMode.GO):
        if not entry:
            continue
        colon = _find_top_level_colon(entry)
        if colon == -1:
            continue
        k = entry[:colon].strip()
        if len(k) >= 2 and k[0] in ('"', "`") and k[-1] == k[0]:
            k = k[1:-1]
        v = entry[colon + 1 :].strip()
        fields[k] = v
    return fields


def _find_top_level_colon(text: str) -> int:
    dp = db = dk = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "`":
            i += 1
            while i < n and text[i] != "`":
                i += 1
            i += 1
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                if text[i - 1] == q:
                    break
            continue
        if ch == "(":
            dp += 1
        elif ch == ")":
            dp = max(0, dp - 1)
        elif ch == "{":
            db += 1
        elif ch == "}":
            db = max(0, db - 1)
        elif ch == "[":
            dk += 1
        elif ch == "]":
            dk = max(0, dk - 1)
        elif ch == ":" and dp == 0 and db == 0 and dk == 0:
            return i
        i += 1
    return -1


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant: {token}")


def _parse_go_raw_schema(expr: str, str_consts: dict[str, str]) -> dict[str, Any] | None:
    s = expr.strip()
    if not s:
        return None
    for prefix in ("json.RawMessage(", "[]byte("):
        if s.startswith(prefix) and s.endswith(")"):
            inner = s[len(prefix) : -1].strip()
            raw_json = _eval_go_str(inner, str_consts)
            if raw_json:
                try:
                    parsed = json.loads(raw_json, parse_constant=_reject_non_finite_json)
                    if isinstance(parsed, dict):
                        return parsed
                except (json.JSONDecodeError, ValueError):
                    return None
    raw_json = _eval_go_str(s, str_consts)
    if raw_json and raw_json.lstrip().startswith("{"):
        try:
            parsed = json.loads(raw_json, parse_constant=_reject_non_finite_json)
            if isinstance(parsed, dict):
                return parsed
        except (json.JSONDecodeError, ValueError):
            return None
    return None


def _parse_go_str_slice(expr: str, str_consts: dict[str, str]) -> list[str]:
    brace = expr.find("{")
    if brace == -1:
        return []
    close = find_matching(expr, brace, "{", "}", mode=LexMode.GO)
    if close == -1:
        return []
    out: list[str] = []
    for item in split_top_level(expr[brace + 1 : close], sep=",", mode=LexMode.GO):
        val = _eval_go_str(item, str_consts)
        if val is not None:
            out.append(val)
    return out


def _parse_go_additional_props(expr: str) -> bool | None:
    s = expr.strip()
    if s == "false" or s.endswith(".FalseSchema") or s == "FalseSchema":
        return False
    if s == "true" or s.endswith(".TrueSchema") or s == "TrueSchema":
        return True
    return None


def _eval_go_scalar(expr: str, str_consts: dict[str, str]) -> Any:
    s = expr.strip()
    if not s or s == "nil":
        return None
    sval = _eval_go_str(s, str_consts)
    if sval is not None:
        return sval
    bval = _eval_go_bool(s)
    if bval is not None:
        return bval
    return _eval_go_number(s)


def _parse_go_scalar_slice(expr: str, str_consts: dict[str, str]) -> list[Any]:
    brace = expr.find("{")
    if brace == -1:
        return []
    close = find_matching(expr, brace, "{", "}", mode=LexMode.GO)
    if close == -1:
        return []
    out: list[Any] = []
    for item in split_top_level(expr[brace + 1 : close], sep=",", mode=LexMode.GO):
        s = item.strip()
        if not s:
            continue
        if s == "nil":
            out.append(None)
            continue
        val = _eval_go_scalar(s, str_consts)
        if val is not None:
            out.append(val)
    return out


def _parse_go_schema_slice(
    expr: str,
    str_consts: dict[str, str],
    structs: dict[str, dict[str, Any]],
    *,
    _depth: int,
) -> list[dict[str, Any]]:
    brace = expr.find("{")
    if brace == -1:
        return []
    close = find_matching(expr, brace, "{", "}", mode=LexMode.GO)
    if close == -1:
        return []
    out: list[dict[str, Any]] = []
    for item in split_top_level(expr[brace + 1 : close], sep=",", mode=LexMode.GO):
        sub = _parse_go_schema_expr(item, str_consts, structs, _depth=_depth + 1)
        if sub is not None:
            out.append(sub)
    return out


def _parse_go_schema_expr(
    expr: str | None,
    str_consts: dict[str, str],
    structs: dict[str, dict[str, Any]],
    *,
    _depth: int = 0,
) -> dict[str, Any] | None:
    if _depth >= _MAX_PARSE_DEPTH or not expr:
        return None
    s = expr.strip()
    if not s or s == "nil":
        return None
    raw_parsed = _parse_go_raw_schema(s, str_consts)
    if raw_parsed is not None:
        return raw_parsed
    is_map = bool(re.match(r"^map\[string\](?:any|interface\{\})\s*\{", s))
    if not (is_map or "Schema{" in s or s.startswith("{")):
        return None
    brace = s.find("{")
    close = find_matching(s, brace, "{", "}", mode=LexMode.GO)
    if close == -1:
        return None
    fields = _extract_go_struct_fields_map(s[brace : close + 1])

    def _pick(*keys: str) -> str | None:
        for k in keys:
            if k in fields:
                return fields[k]
        return None

    out: dict[str, Any] = {}
    raw_type = _pick("type") if is_map else _pick("Type", "type")
    if raw_type is not None:
        tval = _eval_go_str(raw_type, str_consts)
        if tval:
            out["type"] = tval
    if "type" not in out:
        raw_types = _pick("types") if is_map else _pick("Types", "types")
        if raw_types is not None:
            tlist = _parse_go_str_slice(raw_types, str_consts)
            if tlist:
                out["type"] = tlist
    raw_desc = _pick("description") if is_map else _pick("Description", "description")
    if raw_desc is not None:
        dval = _eval_go_str(raw_desc, str_consts)
        if dval:
            out["description"] = dval
    raw_props = _pick("properties") if is_map else _pick("Properties", "properties")
    if raw_props is not None:
        pb = raw_props.find("{")
        pc = find_matching(raw_props, pb, "{", "}", mode=LexMode.GO) if pb != -1 else -1
        if pc != -1:
            props_map: dict[str, Any] = {}
            for pk, pv in _extract_go_struct_fields_map(raw_props[pb : pc + 1]).items():
                sub = _parse_go_schema_expr(pv, str_consts, structs, _depth=_depth + 1)
                props_map[pk] = sub if sub is not None else {}
            out["properties"] = props_map
    raw_req = _pick("required") if is_map else _pick("Required", "required")
    if raw_req is not None:
        req_vals = _parse_go_str_slice(raw_req, str_consts)
        if req_vals:
            out["required"] = req_vals
    raw_ap = (
        _pick("additionalProperties")
        if is_map
        else _pick("AdditionalProperties", "additionalProperties")
    )
    if raw_ap is not None:
        ap = _parse_go_additional_props(raw_ap)
        if ap is not None:
            out["additionalProperties"] = ap
    for go_key, json_key in (
        ("AnyOf", "anyOf"),
        ("OneOf", "oneOf"),
        ("AllOf", "allOf"),
    ):
        raw_comb = _pick(json_key) if is_map else _pick(go_key, json_key)
        if raw_comb is not None:
            variants = _parse_go_schema_slice(raw_comb, str_consts, structs, _depth=_depth)
            if variants:
                out[json_key] = variants
    raw_enum = _pick("enum") if is_map else _pick("Enum", "enum")
    if raw_enum is not None:
        ev = _parse_go_scalar_slice(raw_enum, str_consts)
        if ev:
            out["enum"] = ev
    raw_ref = _pick("$ref") if is_map else _pick("Ref", "$ref")
    if raw_ref is not None:
        rv = _eval_go_str(raw_ref, str_consts)
        if rv:
            out["$ref"] = rv
    raw_const = _pick("const") if is_map else _pick("Const", "const")
    if raw_const is not None:
        if raw_const.strip() == "nil":
            out["const"] = None
        else:
            cv = _eval_go_scalar(raw_const, str_consts)
            if cv is not None:
                out["const"] = cv
    raw_items = _pick("items") if is_map else _pick("Items", "items")
    if raw_items is not None:
        it = _parse_go_schema_expr(raw_items, str_consts, structs, _depth=_depth + 1)
        if it is not None:
            out["items"] = it
    return out or None


def _parse_go_annotations(
    expr: str | None,
    bool_consts: dict[str, bool],
) -> dict[str, Any]:
    if not expr:
        return {}
    brace = expr.find("{")
    if brace == -1:
        return {}
    close = find_matching(expr, brace, "{", "}", mode=LexMode.GO)
    if close == -1:
        return {}
    fields = _extract_go_struct_fields_map(expr[brace : close + 1])
    out: dict[str, Any] = {}
    for k, v in fields.items():
        alias = ANNOTATION_HINT_ALIASES.get(k)
        if alias:
            bval = _eval_go_bool(v, bool_consts)
            if bval is not None:
                out[alias] = bval
    return out


def _parse_mcp_go_options(
    opts: list[str],
    str_consts: dict[str, str],
    bool_consts: dict[str, bool],
    structs: dict[str, dict[str, Any]],
    *,
    resolve_type: Callable[[str | None], dict[str, Any] | None] | None = None,
) -> tuple[str, str | None, dict[str, Any], Any, dict[str, Any]]:
    desc, title, annotations, output_schema, input_schema, _has_in = _parse_mcp_go_options_ext(
        opts,
        str_consts,
        bool_consts,
        structs,
        resolve_type=resolve_type,
    )
    return desc, title, annotations, output_schema, input_schema


def _parse_mcp_go_options_ext(
    opts: list[str],
    str_consts: dict[str, str],
    bool_consts: dict[str, bool],
    structs: dict[str, dict[str, Any]],
    *,
    resolve_type: Callable[[str | None], dict[str, Any] | None] | None = None,
) -> tuple[str, str | None, dict[str, Any], Any, dict[str, Any], bool]:
    desc = ""
    title: str | None = None
    annotations: dict[str, Any] = {}
    input_schema: dict[str, Any] | None = None
    output_schema: Any = None
    properties: dict[str, Any] = {}
    required: list[str] = []
    additional_props: bool | None = None
    has_explicit_input = False

    for opt in opts:
        s = opt.strip()
        m_gen = re.match(
            r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)?(WithInputSchema|WithOutputSchema)\s*\[([^\]]+)\]\s*\(\s*\)$",
            s,
        )
        if m_gen:
            kind, tname = m_gen.group(1), m_gen.group(2).strip()
            sch = _schema_from_go_type(
                tname,
                structs,
                resolve_type=resolve_type,
                for_output=(kind == "WithOutputSchema"),
            )
            if kind == "WithInputSchema":
                input_schema = sch or {"type": "object", "properties": {}, "required": []}
                has_explicit_input = True
            else:
                output_schema = sch
            continue

        m_call = re.match(r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(", s)
        if not m_call:
            continue
        fn = m_call.group(1)
        open_idx = m_call.end() - 1
        close_idx = find_matching(s, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == -1:
            continue
        args = split_top_level(s[open_idx + 1 : close_idx], sep=",", mode=LexMode.GO)
        if fn == "WithDescription" and args:
            val = _eval_go_str(args[0], str_consts)
            if val is not None:
                desc = val
        elif fn == "WithToolTitle" and args:
            val = _eval_go_str(args[0], str_consts)
            if val is not None:
                title = val
        elif fn == "WithTitleAnnotation" and args:
            val = _eval_go_str(args[0], str_consts)
            if val is not None and title is None:
                title = val
        elif fn == "WithSchemaAdditionalProperties" and args:
            bval = _eval_go_bool(args[0], bool_consts)
            if bval is not None:
                additional_props = bval
        elif fn in _GO_OPTION_ANNOTATION_MAP and args:
            bval = _eval_go_bool(args[0], bool_consts)
            if bval is not None:
                annotations[_GO_OPTION_ANNOTATION_MAP[fn]] = bval
        elif fn == "WithToolAnnotation" and args:
            annotations.update(_parse_go_annotations(args[0], bool_consts))
        elif fn == "WithRawInputSchema" and args:
            parsed = _parse_go_raw_schema(args[0], str_consts)
            if parsed is not None:
                input_schema = parsed
                has_explicit_input = True
        elif fn == "WithRawOutputSchema" and args:
            parsed = _parse_go_raw_schema(args[0], str_consts)
            if parsed is not None:
                output_schema = parsed
        elif fn in _GO_OPTION_TYPE_MAP and args:
            pname = _eval_go_str(args[0], str_consts)
            if not pname:
                continue
            has_explicit_input = True
            prop: dict[str, Any] = {"type": _GO_OPTION_TYPE_MAP[fn]}
            is_req = False
            for p_opt in args[1:]:
                ps = p_opt.strip()
                pm = re.match(r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(", ps)
                if not pm:
                    continue
                pfn = pm.group(1)
                po = pm.end() - 1
                pc = find_matching(ps, po, "(", ")", mode=LexMode.GO)
                pargs = (
                    split_top_level(ps[po + 1 : pc], sep=",", mode=LexMode.GO) if pc != -1 else []
                )
                if pfn == "Required":
                    is_req = True
                elif pfn == "Description" and pargs:
                    dval = _eval_go_str(pargs[0], str_consts)
                    if dval:
                        prop["description"] = dval
                elif pfn == "Enum" and pargs:
                    evals = [v for a in pargs if (v := _eval_go_str(a, str_consts)) is not None]
                    if evals:
                        prop["enum"] = evals
                elif pfn == "DefaultString" and pargs:
                    dval = _eval_go_str(pargs[0], str_consts)
                    if dval is not None:
                        prop["default"] = dval
                elif pfn == "DefaultNumber" and pargs:
                    nval = _eval_go_number(pargs[0])
                    if nval is not None:
                        prop["default"] = nval
                elif pfn == "DefaultBool" and pargs:
                    bval = _eval_go_bool(pargs[0], bool_consts)
                    if bval is not None:
                        prop["default"] = bval
            properties[pname] = prop
            if is_req:
                required.append(pname)

    if input_schema is None:
        input_schema = {"type": "object", "properties": properties, "required": required}
    if additional_props is not None and isinstance(input_schema, dict):
        input_schema["additionalProperties"] = additional_props
    return desc, title, annotations, output_schema, input_schema, has_explicit_input


def _is_go_func_decl(code_only: str, pos: int) -> bool:
    prefix = code_only[max(0, pos - 24) : pos]
    return bool(_GO_FUNC_DEF_PREFIX_RE.search(prefix))


def _parse_go_generic_call(
    code_only: str, clean: str, delim_idx: int
) -> tuple[str | None, int, int]:
    """Return (type_params, open_paren, close_paren) or (None, -1, -1)."""
    type_params: str | None = None
    if code_only[delim_idx] == "[":
        br_close = find_matching(code_only, delim_idx, "[", "]", mode=LexMode.GO)
        if br_close == -1:
            return None, -1, -1
        type_params = clean[delim_idx + 1 : br_close]
        p_pos = br_close + 1
        while p_pos < len(code_only) and code_only[p_pos].isspace():
            p_pos += 1
        if p_pos >= len(code_only) or code_only[p_pos] != "(":
            return None, -1, -1
        open_idx = p_pos
    else:
        open_idx = delim_idx
    close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.GO)
    if close_idx == -1:
        return None, -1, -1
    return type_params, open_idx, close_idx


def _extract_handler_io_types(
    handler_arg: str,
    funcs: dict[str, tuple[str | None, str | None]],
) -> tuple[str | None, str | None]:
    h = handler_arg.strip()
    if not h:
        return None, None
    if h.startswith("func"):
        p_open = h.find("(")
        p_close = find_matching(h, p_open, "(", ")", mode=LexMode.GO) if p_open != -1 else -1
        if p_close != -1:
            return _parse_go_handler_sig(h, p_close, h[p_open + 1 : p_close])
        return None, None
    if _GO_IDENT_RE.fullmatch(h.rsplit(".", 1)[-1].strip()):
        h_name = h.rsplit(".", 1)[-1].strip()
        if h_name in funcs:
            return funcs[h_name]
    return None, None


def _extract_go_ann_title(expr: str | None, str_consts: dict[str, str]) -> str | None:
    if not expr:
        return None
    brace = expr.find("{")
    if brace == -1:
        return None
    close = find_matching(expr, brace, "{", "}", mode=LexMode.GO)
    if close == -1:
        return None
    fields = _extract_go_struct_fields_map(expr[brace : close + 1])
    return _eval_go_str(fields.get("Title", ""), str_consts)


def _find_enclosing_go_call(
    code_only: str, clean: str, pos: int
) -> tuple[str | None, int, int] | None:
    """Find innermost enclosing call `Wrapper[In, Out](...)` surrounding pos."""
    dp = db = dk = 0
    i = pos - 1
    while i >= 0:
        ch = code_only[i]
        if ch == ")":
            dp += 1
        elif ch == "(":
            if dp == 0:
                if db != 0 or dk != 0:
                    return None
                close_idx = find_matching(clean, i, "(", ")", mode=LexMode.GO)
                if close_idx != -1 and close_idx > pos:
                    j = i - 1
                    while j >= 0 and code_only[j].isspace():
                        j -= 1
                    type_params: str | None = None
                    if j >= 0 and code_only[j] == "]":
                        # Match opening '[' backwards
                        bd = 1
                        k = j - 1
                        while k >= 0 and bd > 0:
                            if code_only[k] == "]":
                                bd += 1
                            elif code_only[k] == "[":
                                bd -= 1
                            k -= 1
                        if bd == 0:
                            type_params = clean[k + 2 : j]
                            j = k
                            while j >= 0 and code_only[j].isspace():
                                j -= 1
                    if j >= 0 and (code_only[j].isalnum() or code_only[j] == "_"):
                        return type_params, i, close_idx
                return None
            dp -= 1
        elif ch == "}":
            db += 1
        elif ch == "{":
            if db == 0:
                return None
            db -= 1
        elif ch == "]":
            dk += 1
        elif ch == "[":
            if dk == 0:
                return None
            dk -= 1
        i -= 1
    return None


def _build_go_tool_from_obj_lit(
    obj_lit: str,
    rel_path: str,
    line_num: int,
    ctx: _GoPkgContext,
    *,
    type_params: str | None = None,
    handler_args: list[str] = (),  # type: ignore[assignment]
) -> ToolSpec | None:
    fields = _extract_go_struct_fields_map(obj_lit)
    tool_name = _eval_go_str(fields.get("Name", ""), ctx.str_consts)
    if not tool_name:
        return None
    title = _eval_go_str(fields.get("Title", ""), ctx.str_consts)
    if not title:
        title = _extract_go_ann_title(fields.get("Annotations"), ctx.str_consts)
    desc = _eval_go_str(fields.get("Description", ""), ctx.str_consts) or ""
    annotations = _parse_go_annotations(fields.get("Annotations"), ctx.bool_consts)

    in_type: str | None = None
    out_type: str | None = None
    if type_params:
        tparts = split_top_level(type_params, sep=",", mode=LexMode.GO)
        if tparts:
            in_type = tparts[0].strip()
        if len(tparts) >= 2:
            out_type = tparts[1].strip()
    if in_type is None or out_type is None:
        for h_arg in handler_args:
            h_in, h_out = _extract_handler_io_types(h_arg, ctx.funcs)
            if h_in or h_out:
                in_type = in_type or h_in
                out_type = out_type or h_out
                break

    in_expr = fields.get("InputSchema")
    input_schema = _parse_go_schema_expr(in_expr, ctx.str_consts, ctx.structs)
    if input_schema is None and in_expr and _GO_IDENT_RE.fullmatch(in_expr.strip()):
        input_schema = ctx.schema_vars.get(in_expr.strip())
    if input_schema is None:
        input_schema = _schema_from_go_type(
            in_type, ctx.structs, resolve_type=ctx.resolve_type, for_output=False
        )
    out_expr = fields.get("OutputSchema")
    output_schema = _parse_go_schema_expr(out_expr, ctx.str_consts, ctx.structs)
    if output_schema is None and out_expr and _GO_IDENT_RE.fullmatch(out_expr.strip()):
        output_schema = ctx.schema_vars.get(out_expr.strip())
    if output_schema is None:
        output_schema = _schema_from_go_type(
            out_type, ctx.structs, resolve_type=ctx.resolve_type, for_output=True
        )

    return ToolSpec(
        name=tool_name.strip(),
        description=desc.strip(),
        input_schema=input_schema,
        path=rel_path,
        line=line_num,
        source="go",
        annotations=annotations,
        title=title.strip() if title else None,
        output_schema=output_schema,
    )


def _extract_wrapper_named_tool(
    args: list[str],
    type_params: str | None,
    rel_path: str,
    line_num: int,
    ctx: _GoPkgContext,
) -> ToolSpec | None:
    if len(args) < 3:
        return None
    tool_name = _eval_go_str(args[0], ctx.str_consts)
    if not tool_name:
        return None
    desc = _eval_go_str(args[1], ctx.str_consts) or ""
    opt_desc, title, annotations, output_schema, input_schema, has_explicit_in = (
        _parse_mcp_go_options_ext(
            args[3:],
            ctx.str_consts,
            ctx.bool_consts,
            ctx.structs,
            resolve_type=ctx.resolve_type,
        )
    )
    if opt_desc and not desc:
        desc = opt_desc
    if not has_explicit_in:
        in_type: str | None = None
        if type_params:
            tparts = split_top_level(type_params, sep=",", mode=LexMode.GO)
            if tparts:
                in_type = tparts[0].strip()
        if not in_type:
            h_in, _h_out = _extract_handler_io_types(args[2], ctx.funcs)
            in_type = h_in
        inferred_in = _schema_from_go_type(
            in_type, ctx.structs, resolve_type=ctx.resolve_type, for_output=False
        )
        if inferred_in is not None:
            input_schema = inferred_in
    return ToolSpec(
        name=tool_name.strip(),
        description=desc.strip(),
        input_schema=input_schema,
        path=rel_path,
        line=line_num,
        source="go",
        annotations=annotations,
        title=title.strip() if title else None,
        output_schema=output_schema,
    )


def extract_go_tools(
    raw: str,
    rel_path: str,
    *,
    _clean: str | None = None,
    _code_only: str | None = None,
    _pkg_context: _GoPkgContext | None = None,
    _local_tool_var_spans: dict[str, tuple[int, int]] | None = None,
) -> list[ToolSpec]:
    """Extract ToolSpec definitions from a Go MCP server source string."""
    if _pkg_context is None and not _GO_FILTER_RE.search(raw):
        return []
    clean = (
        _clean
        if _clean is not None
        else mask_c_comments(raw.replace("\r\n", "\n"), mode=LexMode.GO)
    )
    code_only = _code_only if _code_only is not None else mask_c_strings(clean, mode=LexMode.GO)
    ctx = _pkg_context if _pkg_context is not None else _collect_go_context(clean, code_only)
    local_spans = (
        _local_tool_var_spans
        if _local_tool_var_spans is not None
        else {k: v[1] for k, v in ctx.tool_vars.items()}
    )

    tools: list[ToolSpec] = []
    seen: set[tuple[str, int]] = set()
    consumed_tool_spans: set[tuple[int, int]] = set()

    def _append(spec: ToolSpec | None) -> None:
        if spec is None:
            return
        key = (spec.name, spec.line or 0)
        if key not in seen:
            seen.add(key)
            tools.append(spec)

    # 1. modelcontextprotocol/go-sdk: mcp.AddTool[In, Out](server, &mcp.Tool{...}, handler)
    for m in _GO_ADD_TOOL_RE.finditer(code_only):
        if _is_go_func_decl(code_only, m.start()):
            continue
        type_params, open_idx, close_idx = _parse_go_generic_call(code_only, clean, m.end() - 1)
        if open_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.GO)
        if len(args) < 2:
            continue
        if len(args) >= 3:
            tool_arg = args[1].strip()
            handler_arg = args[2].strip()
            tool_arg_rel_offset = clean.find(tool_arg, open_idx + 1, close_idx)
        else:
            tool_arg = args[0].strip()
            handler_arg = args[1].strip()
            tool_arg_rel_offset = clean.find(tool_arg, open_idx + 1, close_idx)
        if "NewTool" in tool_arg:
            continue
        obj_lit = ""
        if "{" in tool_arg:
            b_idx = tool_arg.find("{")
            c_idx = find_matching(tool_arg, b_idx, "{", "}", mode=LexMode.GO)
            if c_idx != -1:
                obj_lit = tool_arg[b_idx : c_idx + 1]
                if tool_arg_rel_offset != -1:
                    consumed_tool_spans.add(
                        (tool_arg_rel_offset + b_idx, tool_arg_rel_offset + c_idx)
                    )
        else:
            var_name = tool_arg.lstrip("&").strip()
            var_entry = ctx.tool_vars.get(var_name)
            if var_entry is not None:
                obj_lit = var_entry[0]
                if var_name in local_spans:
                    consumed_tool_spans.add(local_spans[var_name])
        if not obj_lit:
            continue
        _append(
            _build_go_tool_from_obj_lit(
                obj_lit,
                rel_path,
                line_of(clean, m.start()),
                ctx,
                type_params=type_params,
                handler_args=[handler_arg] if handler_arg else [],
            )
        )

    # 2. mark3labs/mcp-go: mcp.NewTool(name, opts...) AND wrapper NewTool[In, Out](name, desc, h)
    for m in _GO_NEW_TOOL_RE.finditer(code_only):
        if _is_go_func_decl(code_only, m.start()):
            continue
        type_params, open_idx, close_idx = _parse_go_generic_call(code_only, clean, m.end() - 1)
        if open_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.GO)
        if not args:
            continue
        tool_name = _eval_go_str(args[0], ctx.str_consts)
        if not tool_name:
            continue
        if len(args) >= 3 and _eval_go_str(args[1], ctx.str_consts) is not None:
            _append(
                _extract_wrapper_named_tool(
                    args, type_params, rel_path, line_of(clean, m.start()), ctx
                )
            )
            continue
        desc, title, annotations, output_schema, input_schema = _parse_mcp_go_options(
            args[1:],
            ctx.str_consts,
            ctx.bool_consts,
            ctx.structs,
            resolve_type=ctx.resolve_type,
        )
        _append(
            ToolSpec(
                name=tool_name.strip(),
                description=desc.strip(),
                input_schema=input_schema,
                path=rel_path,
                line=line_of(clean, m.start()),
                source="go",
                annotations=annotations,
                title=title.strip() if title else None,
                output_schema=output_schema,
            )
        )

    # 3. mark3labs/mcp-go: mcp.NewToolWithRawSchema(name, description, rawSchema)
    for m in _GO_NEW_TOOL_RAW_RE.finditer(code_only):
        if _is_go_func_decl(code_only, m.start()):
            continue
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.GO)
        if len(args) < 3:
            continue
        tool_name = _eval_go_str(args[0], ctx.str_consts)
        if not tool_name:
            continue
        desc = _eval_go_str(args[1], ctx.str_consts) or ""
        input_schema = _parse_go_raw_schema(args[2], ctx.str_consts)
        _append(
            ToolSpec(
                name=tool_name.strip(),
                description=desc.strip(),
                input_schema=input_schema,
                path=rel_path,
                line=line_of(clean, m.start()),
                source="go",
            )
        )

    # 4. Private wrapper DSL (e.g. mcp-grafana): MustTool[In, Out](name, desc, handler, opts...)
    for m in _GO_MUST_TOOL_RE.finditer(code_only):
        if _is_go_func_decl(code_only, m.start()):
            continue
        type_params, open_idx, close_idx = _parse_go_generic_call(code_only, clean, m.end() - 1)
        if open_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.GO)
        _append(
            _extract_wrapper_named_tool(args, type_params, rel_path, line_of(clean, m.start()), ctx)
        )

    # 5. Wrapped mcp.Tool{...} literals (e.g. github-mcp-server NewTool / NewToolWithSchemaOptions)
    for m in _GO_QUAL_TOOL_LIT_RE.finditer(code_only):
        pkg_alias = m.group(1)
        if pkg_alias not in ctx.mcp_pkg_aliases:
            continue
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "{", "}", mode=LexMode.GO)
        if close_idx == -1 or (open_idx, close_idx) in consumed_tool_spans:
            continue
        obj_lit = clean[open_idx : close_idx + 1]
        enclosing = _find_enclosing_go_call(code_only, clean, m.start())
        type_params: str | None = None
        handler_args: list[str] = []
        if enclosing is not None:
            type_params, c_open, c_close = enclosing
            c_args = split_top_level(clean[c_open + 1 : c_close], sep=",", mode=LexMode.GO)
            handler_args = [
                a for a in c_args if "mcp.Tool" not in a and f"{pkg_alias}.Tool" not in a
            ]
        else:
            fields_preview = _extract_go_struct_fields_map(obj_lit)
            if not any(k in fields_preview for k in ("Description", "InputSchema", "Annotations")):
                continue
        _append(
            _build_go_tool_from_obj_lit(
                obj_lit,
                rel_path,
                line_of(clean, m.start()),
                ctx,
                type_params=type_params,
                handler_args=handler_args,
            )
        )

    return tools


def _build_go_pkg_resolver(
    pkg_dir: str,
    pkg_name: str,
    pkg_raw_structs: dict[tuple[str, str], dict[str, tuple[dict[str, Any], list[str]]]],
    pkg_aliases: dict[tuple[str, str], dict[str, str]],
    pkg_imports: dict[tuple[str, str], dict[str, str]],
) -> tuple[dict[str, dict[str, Any]], Callable[[str | None], dict[str, Any] | None]]:
    cur_key = (pkg_dir, pkg_name)
    all_keys = list(pkg_raw_structs.keys())

    def _find_target_pkg(alias: str) -> tuple[str, str] | None:
        imp_path = pkg_imports.get(cur_key, {}).get(alias)
        if imp_path:
            imp_norm = imp_path.strip("/")
            best: tuple[str, str] | None = None
            best_len = -1
            for cand_dir, cand_name in all_keys:
                if (cand_dir, cand_name) == cur_key:
                    continue
                if not cand_dir:
                    continue
                if imp_norm == cand_dir or imp_norm.endswith("/" + cand_dir):
                    if len(cand_dir) > best_len:
                        best = (cand_dir, cand_name)
                        best_len = len(cand_dir)
            if best is not None:
                return best
            imp_tail = _default_import_alias(imp_norm)
            matches = [k for k in all_keys if k != cur_key and k[1] == imp_tail]
            if len(matches) == 1:
                return matches[0]
        matches = [k for k in all_keys if k != cur_key and k[1] == alias]
        return matches[0] if len(matches) == 1 else None

    def _resolve_in_pkg(
        pkg_key: tuple[str, str],
        type_name: str,
        visited: frozenset[tuple[str, str, str]],
        depth: int,
    ) -> dict[str, Any] | None:
        if depth >= _MAX_PARSE_DEPTH:
            return None
        cleaned = type_name.strip().lstrip("*").strip()
        if not cleaned:
            return None
        target_pkg = pkg_key
        short = cleaned
        if "." in cleaned:
            alias, short = cleaned.rsplit(".", 1)
            found_pkg = _find_target_pkg(alias) if pkg_key == cur_key else None
            if found_pkg is None:
                # Try resolving relative to pkg_key's imports as well.
                imp_path = pkg_imports.get(pkg_key, {}).get(alias)
                if imp_path:
                    imp_norm = imp_path.strip("/")
                    for cand_dir, cand_name in all_keys:
                        if cand_dir and (imp_norm == cand_dir or imp_norm.endswith("/" + cand_dir)):
                            found_pkg = (cand_dir, cand_name)
                            break
                if found_pkg is None:
                    matches = [k for k in all_keys if k[1] == alias]
                    if len(matches) == 1:
                        found_pkg = matches[0]
            if found_pkg is None:
                return None
            target_pkg = found_pkg
        vkey = (target_pkg[0], target_pkg[1], short)
        if vkey in visited:
            return None
        next_vis = visited | {vkey}
        raw_map = pkg_raw_structs.get(target_pkg, {})
        if short in raw_map:
            base, embedded = raw_map[short]
            return _merge_embedded_go_schema(
                base,
                embedded,
                lambda emb, _vis, d: _resolve_in_pkg(target_pkg, emb, next_vis, d),
                frozenset(),
                depth,
            )
        alias_target = pkg_aliases.get(target_pkg, {}).get(short)
        if alias_target:
            return _resolve_in_pkg(target_pkg, alias_target, next_vis, depth + 1)
        return None

    structs: dict[str, dict[str, Any]] = {}
    for sname in pkg_raw_structs.get(cur_key, {}):
        resolved = _resolve_in_pkg(cur_key, sname, frozenset(), 0)
        if resolved is not None:
            structs[sname] = resolved
    for aname, target in pkg_aliases.get(cur_key, {}).items():
        resolved = _resolve_in_pkg(cur_key, target, frozenset({(cur_key[0], cur_key[1], aname)}), 0)
        if resolved is not None:
            structs.setdefault(aname, resolved)

    def _resolve_type(type_name: str | None) -> dict[str, Any] | None:
        if not type_name:
            return None
        return _resolve_in_pkg(cur_key, type_name, frozenset(), 0)

    return structs, _resolve_type


def scan_go_mcp_files(
    target: Path,
    *,
    ignore_paths: list[str] | None = None,
) -> tuple[list[ToolSpec], list[Finding]]:
    """Scan Go source files under target for MCP tool definitions and SSE deprecations."""
    tools: list[ToolSpec] = []
    findings: list[Finding] = []
    file_infos: list[_GoFileInfo] = []

    # Pass 1: Collect package facts across all non-ignored Go files.
    for fpath in iter_go_files(target):
        rel_path = display_path(fpath, target)
        if path_is_ignored(rel_path, ignore_paths):
            continue
        raw, read_err = read_text_safe(fpath, max_bytes=MAX_SOURCE_BYTES)
        if read_err is not None:
            if read_err.startswith("encoding:"):
                findings.append(
                    Finding(
                        rule_id="MCP_ENCODING",
                        severity=Severity.ERROR,
                        category="mcp",
                        message=f"Go file is not valid UTF-8: {read_err[10:]}",
                        path=rel_path,
                    )
                )
            continue
        assert raw is not None
        normalized = raw.replace("\r\n", "\n")
        header = "\n".join(normalized.splitlines()[:10])
        if _GO_GENERATED_RE.search(header):
            continue
        has_mcp_signals = bool(_GO_FILTER_RE.search(normalized))
        clean = mask_c_comments(normalized, mode=LexMode.GO)
        code_only = mask_c_strings(clean, mode=LexMode.GO)
        parent_posix = Path(rel_path).parent.as_posix()
        pkg_dir = "" if parent_posix == "." else parent_posix
        file_infos.append(
            _collect_go_file_facts(
                fpath,
                rel_path,
                clean,
                code_only,
                pkg_dir=pkg_dir,
                has_mcp_signals=has_mcp_signals,
            )
        )

    pkg_str_consts: dict[tuple[str, str], dict[str, str]] = {}
    pkg_bool_consts: dict[tuple[str, str], dict[str, bool]] = {}
    pkg_raw_structs: dict[tuple[str, str], dict[str, tuple[dict[str, Any], list[str]]]] = {}
    pkg_aliases: dict[tuple[str, str], dict[str, str]] = {}
    pkg_funcs: dict[tuple[str, str], dict[str, tuple[str | None, str | None]]] = {}
    pkg_tool_vars: dict[tuple[str, str], dict[str, tuple[str, tuple[int, int]]]] = {}
    pkg_imports: dict[tuple[str, str], dict[str, str]] = {}

    for info in file_infos:
        key = (info.pkg_dir, info.pkg_name)
        sc = pkg_str_consts.setdefault(key, {})
        for k, v in info.str_consts.items():
            sc.setdefault(k, v)
        bc = pkg_bool_consts.setdefault(key, {})
        for k, v in info.bool_consts.items():
            bc.setdefault(k, v)
        rs = pkg_raw_structs.setdefault(key, {})
        for k, v in info.raw_structs.items():
            rs.setdefault(k, v)
        ta = pkg_aliases.setdefault(key, {})
        for k, v in info.type_aliases.items():
            ta.setdefault(k, v)
        fn = pkg_funcs.setdefault(key, {})
        for k, v in info.funcs.items():
            fn.setdefault(k, v)
        tv = pkg_tool_vars.setdefault(key, {})
        for k, v in info.tool_vars.items():
            tv.setdefault(k, v)
        im = pkg_imports.setdefault(key, {})
        for k, v in info.imports.items():
            im.setdefault(k, v)

    pkg_contexts: dict[tuple[str, str], _GoPkgContext] = {}
    for key in pkg_raw_structs:
        structs, resolve_type = _build_go_pkg_resolver(
            key[0], key[1], pkg_raw_structs, pkg_aliases, pkg_imports
        )
        pkg_contexts[key] = _GoPkgContext(
            str_consts=pkg_str_consts.get(key, {}),
            bool_consts=pkg_bool_consts.get(key, {}),
            structs=structs,
            funcs=pkg_funcs.get(key, {}),
            tool_vars=pkg_tool_vars.get(key, {}),
            schema_vars={},
            mcp_pkg_aliases=_mcp_aliases_from_imports(pkg_imports.get(key, {})),
            resolve_type=resolve_type,
        )

    # Pass 2: Extract SSE deprecations and tools using merged package contexts.
    for info in file_infos:
        if not info.has_mcp_signals:
            continue
        sse_lines: list[int] = []
        for match in _GO_SSE_CALL_RE.finditer(info.code_only):
            prefix = info.code_only[max(0, match.start() - 12) : match.start()]
            if _GO_DEF_SSE_RE.search(prefix + match.group(0)):
                continue
            sse_lines.append(line_of(info.clean, match.start()))
        for match in _GO_SSE_HANDLER_RE.finditer(info.code_only):
            sse_lines.append(line_of(info.clean, match.start()))
        if sse_lines:
            findings.append(
                Finding(
                    rule_id="MCP_DEPRECATED_SSE_TRANSPORT",
                    severity=Severity.WARNING,
                    category="mcp",
                    message=(
                        "Deprecated HTTP+SSE transport detected; prefer Streamable HTTP "
                        "(MCP 2026-07-28 spec)."
                    ),
                    path=info.rel_path,
                    line=min(sse_lines),
                    suggestion="Migrate from SSE transport to Streamable HTTP.",
                )
            )
        pkg_ctx = pkg_contexts[(info.pkg_dir, info.pkg_name)]
        # File-local constants/vars/schemas override package-wide defaults when defined locally.
        merged_str = {**pkg_ctx.str_consts, **info.str_consts}
        merged_bool = {**pkg_ctx.bool_consts, **info.bool_consts}
        assert pkg_ctx.resolve_type is not None
        local_schema_vars = _resolve_raw_schema_vars(
            info.raw_schema_vars,
            merged_str,
            pkg_ctx.structs,
            pkg_ctx.resolve_type,
        )
        local_ctx = _GoPkgContext(
            str_consts=merged_str,
            bool_consts=merged_bool,
            structs=pkg_ctx.structs,
            funcs={**pkg_ctx.funcs, **info.funcs},
            tool_vars={**pkg_ctx.tool_vars, **info.tool_vars},
            schema_vars=local_schema_vars,
            mcp_pkg_aliases=_mcp_aliases_from_imports(info.imports),
            resolve_type=pkg_ctx.resolve_type,
        )
        local_spans = {k: v[1] for k, v in info.tool_vars.items()}
        tools.extend(
            extract_go_tools(
                "",
                info.rel_path,
                _clean=info.clean,
                _code_only=info.code_only,
                _pkg_context=local_ctx,
                _local_tool_var_spans=local_spans,
            )
        )

    return tools, findings


class GoMCPScanner:
    """Scanner for Go MCP servers (go-sdk & mcp-go)."""

    name = "go"

    def scan(
        self,
        target: Path,
        *,
        ignore_paths: list[str] | None = None,
    ) -> ScanResult:
        tools, findings = scan_go_mcp_files(target, ignore_paths=ignore_paths)
        return ScanResult(tools=tools, findings=findings)
