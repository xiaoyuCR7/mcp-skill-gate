"""Zero-dependency Go MCP tool extractor (modelcontextprotocol/go-sdk & mark3labs/mcp-go)."""

from __future__ import annotations

import json
import re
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
    r"\b(?:mcp|AddTool|NewTool|NewToolWithRawSchema|NewSSEServer|NewSSEHandler|SSEHandler)\b"
)
_GO_GENERATED_RE = re.compile(r"^//\s*Code generated .* DO NOT EDIT\.", re.MULTILINE)
_GO_SSE_CALL_RE = re.compile(r"\b(?:NewSSEServer|NewSSEHandler)\s*\(")
_GO_SSE_HANDLER_RE = re.compile(r"&\s*[A-Za-z0-9_.]*SSEHandler\b")
_GO_DEF_SSE_RE = re.compile(r"\bfunc\s+(?:NewSSEServer|NewSSEHandler)\s*\(")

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
_GO_NEW_TOOL_RE = re.compile(r"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?NewTool\s*\(")
_GO_NEW_TOOL_RAW_RE = re.compile(r"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?NewToolWithRawSchema\s*\(")
_GO_TOOL_VAR_RE = re.compile(
    r"\b(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*&?\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?Tool\s*\{"
)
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


def _parse_go_struct_fields(
    body: str,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    properties: dict[str, dict[str, Any]] = {}
    required: list[str] = []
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
    return properties, required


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


def _collect_go_context(
    clean: str,
    code_only: str,
) -> tuple[
    dict[str, str],
    dict[str, bool],
    dict[str, dict[str, Any]],
    dict[str, tuple[str | None, str | None]],
    dict[str, str],
    dict[str, dict[str, Any]],
]:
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

    structs: dict[str, dict[str, Any]] = {}
    for m in _GO_STRUCT_RE.finditer(code_only):
        name = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "{", "}", mode=LexMode.GO)
        if close_idx == -1:
            continue
        body = clean[open_idx + 1 : close_idx]
        props, req = _parse_go_struct_fields(body)
        structs[name] = {
            "type": "object",
            "properties": props,
            "required": req,
        }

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

    tool_vars: dict[str, str] = {}
    for m in _GO_TOOL_VAR_RE.finditer(code_only):
        var_name = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "{", "}", mode=LexMode.GO)
        if close_idx != -1:
            tool_vars.setdefault(var_name, clean[open_idx : close_idx + 1])

    schema_vars: dict[str, dict[str, Any]] = {}
    for m in re.finditer(
        r"\b([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*_?\w+)?\s*(?::=|=)\s*"
        r"(jsonschema\.For\s*\[([^\]]+)\]|"
        r"json\.RawMessage\s*\(|"
        r"&?\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?Schema\s*\{|"
        r"map\[string\](?:any|interface\{\})\s*\{)",
        code_only,
    ):
        vname = m.group(1)
        rhs_start = m.start(2)
        gen_type = m.group(3)
        if gen_type:
            sch = _schema_from_go_type(gen_type, structs)
            if sch is not None:
                schema_vars.setdefault(vname, sch)
            continue
        match_txt = m.group(2)
        if match_txt.endswith("("):
            o_idx = m.end() - 1
            c_idx = find_matching(clean, o_idx, "(", ")", mode=LexMode.GO)
            if c_idx != -1:
                parsed = _parse_go_raw_schema(clean[rhs_start : c_idx + 1], str_consts)
                if parsed is not None:
                    schema_vars.setdefault(vname, parsed)
        elif match_txt.endswith("{"):
            o_idx = m.end() - 1
            c_idx = find_matching(clean, o_idx, "{", "}", mode=LexMode.GO)
            if c_idx != -1:
                parsed = _parse_go_schema_expr(clean[rhs_start : c_idx + 1], str_consts, structs)
                if parsed is not None:
                    schema_vars.setdefault(vname, parsed)

    return str_consts, bool_consts, structs, funcs, tool_vars, schema_vars


def _parse_go_handler_sig(
    src: str, params_close_idx: int, params_text: str
) -> tuple[str | None, str | None]:
    params = split_top_level(params_text, sep=",", mode=LexMode.GO)
    in_type: str | None = None
    if len(params) >= 3:
        in_type = _extract_param_type(params[2])
    rest = src[params_close_idx + 1 :].lstrip()
    out_type: str | None = None
    if rest.startswith("("):
        ret_close = find_matching(rest, 0, "(", ")", mode=LexMode.GO)
        if ret_close != -1:
            rets = split_top_level(rest[1:ret_close], sep=",", mode=LexMode.GO)
            if len(rets) >= 3:
                out_type = _extract_param_type(rets[1])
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
) -> dict[str, Any] | None:
    if not type_name:
        return None
    cleaned = type_name.strip().lstrip("*").strip()
    if not cleaned or cleaned in ("any", "interface{}"):
        return None
    if re.fullmatch(r"struct\s*\{\s*\}", cleaned):
        return {"type": "object", "properties": {}, "additionalProperties": False}
    if cleaned.startswith("[]"):
        return {"type": "array"}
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
                    parsed = json.loads(raw_json)
                    if isinstance(parsed, dict):
                        return parsed
                except json.JSONDecodeError:
                    return None
    raw_json = _eval_go_str(s, str_consts)
    if raw_json and raw_json.lstrip().startswith("{"):
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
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
    if "Schema{" in s or s.startswith("{"):
        brace = s.find("{")
        close = find_matching(s, brace, "{", "}", mode=LexMode.GO)
        if close != -1:
            fields = _extract_go_struct_fields_map(s[brace : close + 1])
            out: dict[str, Any] = {}
            tval = _eval_go_str(fields.get("Type", ""), str_consts)
            if tval:
                out["type"] = tval
            dval = _eval_go_str(fields.get("Description", ""), str_consts)
            if dval:
                out["description"] = dval
            if "Properties" in fields:
                prop_lit = fields["Properties"]
                pb = prop_lit.find("{")
                pc = find_matching(prop_lit, pb, "{", "}", mode=LexMode.GO) if pb != -1 else -1
                if pc != -1:
                    props_map: dict[str, Any] = {}
                    for pk, pv in _extract_go_struct_fields_map(prop_lit[pb : pc + 1]).items():
                        sub = _parse_go_schema_expr(pv, str_consts, structs, _depth=_depth + 1)
                        props_map[pk] = sub if sub is not None else {}
                    out["properties"] = props_map
            if "Required" in fields:
                req_vals = _parse_go_str_slice(fields["Required"], str_consts)
                if req_vals:
                    out["required"] = req_vals
            if "AdditionalProperties" in fields:
                ap = _parse_go_additional_props(fields["AdditionalProperties"])
                if ap is not None:
                    out["additionalProperties"] = ap
            return out or None
    if re.match(r"^map\[string\](?:any|interface\{\})\s*\{", s):
        brace = s.find("{")
        close = find_matching(s, brace, "{", "}", mode=LexMode.GO)
        if close != -1:
            fields = _extract_go_struct_fields_map(s[brace : close + 1])
            tval = _eval_go_str(fields.get("type", ""), str_consts)
            if tval:
                res: dict[str, Any] = {"type": tval}
                if "properties" in fields:
                    p_raw = fields["properties"]
                    pb = p_raw.find("{")
                    pc = find_matching(p_raw, pb, "{", "}", mode=LexMode.GO) if pb != -1 else -1
                    if pc != -1:
                        props_map = {}
                        for pk, pv in _extract_go_struct_fields_map(p_raw[pb : pc + 1]).items():
                            sub = _parse_go_schema_expr(pv, str_consts, structs, _depth=_depth + 1)
                            props_map[pk] = sub if sub is not None else {}
                        res["properties"] = props_map
                if "required" in fields:
                    req_vals = _parse_go_str_slice(fields["required"], str_consts)
                    if req_vals:
                        res["required"] = req_vals
                if "additionalProperties" in fields:
                    ap = _parse_go_additional_props(fields["additionalProperties"])
                    if ap is not None:
                        res["additionalProperties"] = ap
                return res
    return None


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
) -> tuple[str, str | None, dict[str, Any], Any, dict[str, Any]]:
    desc = ""
    title: str | None = None
    annotations: dict[str, Any] = {}
    input_schema: dict[str, Any] | None = None
    output_schema: Any = None
    properties: dict[str, Any] = {}
    required: list[str] = []
    additional_props: bool | None = None

    for opt in opts:
        s = opt.strip()
        m_gen = re.match(
            r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)?(WithInputSchema|WithOutputSchema)\s*\[([^\]]+)\]\s*\(\s*\)$",
            s,
        )
        if m_gen:
            kind, tname = m_gen.group(1), m_gen.group(2).strip()
            sch = _schema_from_go_type(tname, structs)
            if kind == "WithInputSchema":
                input_schema = sch or {"type": "object", "properties": {}, "required": []}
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
        elif fn == "WithRawOutputSchema" and args:
            parsed = _parse_go_raw_schema(args[0], str_consts)
            if parsed is not None:
                output_schema = parsed
        elif fn in _GO_OPTION_TYPE_MAP and args:
            pname = _eval_go_str(args[0], str_consts)
            if not pname:
                continue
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
    return desc, title, annotations, output_schema, input_schema


def extract_go_tools(
    raw: str,
    rel_path: str,
    *,
    _clean: str | None = None,
    _code_only: str | None = None,
) -> list[ToolSpec]:
    """Extract ToolSpec definitions from a Go MCP server source string."""
    if not _GO_FILTER_RE.search(raw):
        return []
    clean = (
        _clean
        if _clean is not None
        else mask_c_comments(raw.replace("\r\n", "\n"), mode=LexMode.GO)
    )
    code_only = _code_only if _code_only is not None else mask_c_strings(clean, mode=LexMode.GO)
    str_consts, bool_consts, structs, funcs, tool_vars, schema_vars = _collect_go_context(
        clean, code_only
    )
    tools: list[ToolSpec] = []
    seen: set[tuple[str, int]] = set()

    def _append(spec: ToolSpec) -> None:
        key = (spec.name, spec.line or 0)
        if key not in seen:
            seen.add(key)
            tools.append(spec)

    # 1. modelcontextprotocol/go-sdk: mcp.AddTool[In, Out](server, &mcp.Tool{...}, handler)
    for m in _GO_ADD_TOOL_RE.finditer(code_only):
        delim_idx = m.end() - 1
        type_params: str | None = None
        if code_only[delim_idx] == "[":
            br_close = find_matching(code_only, delim_idx, "[", "]", mode=LexMode.GO)
            if br_close == -1:
                continue
            type_params = clean[delim_idx + 1 : br_close]
            p_pos = br_close + 1
            while p_pos < len(code_only) and code_only[p_pos].isspace():
                p_pos += 1
            if p_pos >= len(code_only) or code_only[p_pos] != "(":
                continue
            open_idx = p_pos
        else:
            open_idx = delim_idx
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.GO)
        if len(args) < 2:
            continue
        # Handle both mcp.AddTool(server, tool, handler) and server.AddTool(tool, handler).
        if len(args) >= 3:
            tool_arg = args[1].strip()
            handler_arg = args[2].strip()
        else:
            tool_arg = args[0].strip()
            handler_arg = args[1].strip()
        if "NewTool" in tool_arg:
            continue
        obj_lit = ""
        if "{" in tool_arg:
            b_idx = tool_arg.find("{")
            c_idx = find_matching(tool_arg, b_idx, "{", "}", mode=LexMode.GO)
            if c_idx != -1:
                obj_lit = tool_arg[b_idx : c_idx + 1]
        else:
            var_name = tool_arg.lstrip("&").strip()
            obj_lit = tool_vars.get(var_name, "")
        if not obj_lit:
            continue
        fields = _extract_go_struct_fields_map(obj_lit)
        tool_name = _eval_go_str(fields.get("Name", ""), str_consts)
        if not tool_name:
            continue
        title = _eval_go_str(fields.get("Title", ""), str_consts)
        desc = _eval_go_str(fields.get("Description", ""), str_consts) or ""
        annotations = _parse_go_annotations(fields.get("Annotations"), bool_consts)

        in_type: str | None = None
        out_type: str | None = None
        if type_params:
            tparts = split_top_level(type_params, sep=",", mode=LexMode.GO)
            if tparts:
                in_type = tparts[0].strip()
            if len(tparts) >= 2:
                out_type = tparts[1].strip()
        if (in_type is None or out_type is None) and handler_arg:
            if handler_arg.startswith("func"):
                p_open = handler_arg.find("(")
                p_close = (
                    find_matching(handler_arg, p_open, "(", ")", mode=LexMode.GO)
                    if p_open != -1
                    else -1
                )
                if p_close != -1:
                    h_in, h_out = _parse_go_handler_sig(
                        handler_arg, p_close, handler_arg[p_open + 1 : p_close]
                    )
                    in_type = in_type or h_in
                    out_type = out_type or h_out
            else:
                h_name = handler_arg.rsplit(".", 1)[-1].strip()
                if h_name in funcs:
                    h_in, h_out = funcs[h_name]
                    in_type = in_type or h_in
                    out_type = out_type or h_out

        in_expr = fields.get("InputSchema")
        input_schema = _parse_go_schema_expr(in_expr, str_consts, structs)
        if input_schema is None and in_expr and _GO_IDENT_RE.fullmatch(in_expr.strip()):
            input_schema = schema_vars.get(in_expr.strip())
        if input_schema is None:
            input_schema = _schema_from_go_type(in_type, structs)
        out_expr = fields.get("OutputSchema")
        output_schema = _parse_go_schema_expr(out_expr, str_consts, structs)
        if output_schema is None and out_expr and _GO_IDENT_RE.fullmatch(out_expr.strip()):
            output_schema = schema_vars.get(out_expr.strip())
        if output_schema is None:
            output_schema = _schema_from_go_type(out_type, structs)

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

    # 2. mark3labs/mcp-go: mcp.NewTool(name, opts...)
    for m in _GO_NEW_TOOL_RE.finditer(code_only):
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.GO)
        if not args:
            continue
        tool_name = _eval_go_str(args[0], str_consts)
        if not tool_name:
            continue
        desc, title, annotations, output_schema, input_schema = _parse_mcp_go_options(
            args[1:], str_consts, bool_consts, structs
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
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.GO)
        if close_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.GO)
        if len(args) < 3:
            continue
        tool_name = _eval_go_str(args[0], str_consts)
        if not tool_name:
            continue
        desc = _eval_go_str(args[1], str_consts) or ""
        input_schema = _parse_go_raw_schema(args[2], str_consts)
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

    return tools


def scan_go_mcp_files(
    target: Path,
    *,
    ignore_paths: list[str] | None = None,
) -> tuple[list[ToolSpec], list[Finding]]:
    """Scan Go source files under target for MCP tool definitions and SSE deprecations."""
    tools: list[ToolSpec] = []
    findings: list[Finding] = []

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
        if not _GO_FILTER_RE.search(normalized):
            continue

        clean = mask_c_comments(normalized, mode=LexMode.GO)
        code_only = mask_c_strings(clean, mode=LexMode.GO)
        sse_lines: list[int] = []
        for match in _GO_SSE_CALL_RE.finditer(code_only):
            prefix = code_only[max(0, match.start() - 12) : match.start()]
            if _GO_DEF_SSE_RE.search(prefix + match.group(0)):
                continue
            sse_lines.append(line_of(clean, match.start()))
        for match in _GO_SSE_HANDLER_RE.finditer(code_only):
            sse_lines.append(line_of(clean, match.start()))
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
                    path=rel_path,
                    line=min(sse_lines),
                    suggestion="Migrate from SSE transport to Streamable HTTP.",
                )
            )
        tools.extend(extract_go_tools(normalized, rel_path, _clean=clean, _code_only=code_only))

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
