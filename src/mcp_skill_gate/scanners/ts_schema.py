"""JS/TS expression, object literal, annotation, and schema helpers for MCP scanning."""

from __future__ import annotations

import re
from typing import Any

from mcp_skill_gate.scanners.c_syntax import LexMode, find_matching, split_top_level

_ZOD_TYPE_MAP = {
    "string": "string",
    "number": "number",
    "int": "integer",
    "boolean": "boolean",
    "array": "array",
    "object": "object",
    "record": "object",
    "enum": "string",
    "nativeEnum": "string",
    "literal": "string",
    "date": "string",
}
_VALIBOT_TYPE_MAP = {
    "string": "string",
    "picklist": "string",
    "enum": "string",
    "literal": "string",
    "date": "string",
    "number": "number",
    "boolean": "boolean",
    "array": "array",
    "object": "object",
    "record": "object",
}
_TYPEBOX_TYPE_MAP = {
    "String": "string",
    "Literal": "string",
    "Number": "number",
    "Integer": "integer",
    "Boolean": "boolean",
    "Array": "array",
    "Object": "object",
    "Record": "object",
}
_STD_WRAPPER_RE = re.compile(r"^(?:v\.(?:optional|nullable|nullish|pipe)|Type\.Optional)\s*\(")
_HAS_ZOD_RE = re.compile(r"\bz\s*\.")
_STD_SCHEMA_OBJ_RE = re.compile(r"^(?:v\.object|type|Type\.Object)\s*\(")
_SCHEMA_HELPER_NAMES = (
    "fromJsonSchema",
    "jsonSchema2020",
    "zodToJsonSchema",
    "toJsonSchema",
    "toStandardJsonSchema",
)
_JS_ESCAPE_RE = re.compile(
    r"\\(?:(u\{[0-9a-fA-F]+\})|(u[0-9a-fA-F]{4})|(x[0-9a-fA-F]{2})|([nrt\\\"'`]))"
)
_JS_SIMPLE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "\\": "\\",
    '"': '"',
    "'": "'",
    "`": "`",
}
_CONST_OBJ_RE = re.compile(
    r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;\n]+)?=\s*\{"
)
_CONST_ARR_RE = re.compile(
    r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;\n]+)?=\s*\["
)
_CONST_STR_RE = re.compile(
    r"""\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;\n]+)?=\s*(['"])((?:\\.|(?!\2)[^\r\n])*?)\2"""
)
_CONST_TEMPLATE_STR_RE = re.compile(
    r"""\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;\n]+)?=\s*`((?:\\.|[^`])*)`""",
    re.DOTALL,
)
_CONST_ZOD_RE = re.compile(
    r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;\n]+)?=\s*z\.object\s*\("
)


def _unescape_js_string(raw: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            cp = int(match.group(1)[2:-1], 16)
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
        simple = match.group(4)
        return _JS_SIMPLE_ESCAPES.get(simple, match.group(0))

    return _JS_ESCAPE_RE.sub(_repl, raw)


def eval_string_expr(expr: str, str_consts: dict[str, str] | None = None) -> str | None:
    """Resolve a JS/TS string literal, concatenated literals, or simple const reference."""
    s = expr.strip()
    if not s:
        return None
    if str_consts and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", s):
        return str_consts.get(s)

    parts = split_top_level(s, sep="+", mode=LexMode.TS)
    if len(parts) > 1:
        resolved: list[str] = []
        for part in parts:
            val = eval_string_expr(part, str_consts)
            if val is None:
                return None
            resolved.append(val)
        return "".join(resolved)

    if len(s) >= 2 and s[0] in ("'", '"', "`") and s[-1] == s[0]:
        inner = s[1:-1]
        if s[0] == "`" and "${" in inner:
            if str_consts:
                inner = re.sub(
                    r"\$\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}",
                    lambda m: str_consts[m.group(1)] if m.group(1) in str_consts else m.group(0),
                    inner,
                )
            if "${" in inner:
                return None
        return _unescape_js_string(inner)
    return None


def extract_object_props(
    obj_text: str,
    obj_consts: dict[str, dict[str, str]] | None = None,
) -> dict[str, str]:
    """Extract top-level key -> raw value expression mapping from a JS/TS object literal."""
    body = obj_text.strip()
    if body.startswith("{") and body.endswith("}"):
        body = body[1:-1]
    props: dict[str, str] = {}
    for entry in split_top_level(body, sep=",", mode=LexMode.TS):
        if not entry:
            continue
        if entry.startswith("..."):
            spread_name = entry[3:].strip()
            if obj_consts and spread_name in obj_consts:
                props.update(obj_consts[spread_name])
            continue
        depth_p = depth_b = depth_k = 0
        colon_idx = -1
        i = 0
        while i < len(entry):
            ch = entry[i]
            if ch in ("'", '"', "`"):
                q = ch
                i += 1
                while i < len(entry):
                    if entry[i] == "\\" and i + 1 < len(entry):
                        i += 2
                        continue
                    i += 1
                    if entry[i - 1] == q:
                        break
                continue
            if ch == "(":
                depth_p += 1
            elif ch == ")":
                depth_p = max(0, depth_p - 1)
            elif ch == "{":
                depth_b += 1
            elif ch == "}":
                depth_b = max(0, depth_b - 1)
            elif ch == "[":
                depth_k += 1
            elif ch == "]":
                depth_k = max(0, depth_k - 1)
            elif ch == ":" and depth_p == 0 and depth_b == 0 and depth_k == 0:
                colon_idx = i
                break
            i += 1
        if colon_idx == -1:
            key = entry.strip()
            if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", key):
                props[key] = key
            continue
        key_raw = entry[:colon_idx].strip()
        val_raw = entry[colon_idx + 1 :].strip()
        if len(key_raw) >= 2 and key_raw[0] in ("'", '"') and key_raw[-1] == key_raw[0]:
            key = key_raw[1:-1]
        else:
            key = key_raw
        props[key] = val_raw
    return props


def _parse_bool(raw: str | None) -> bool | None:
    if raw is None:
        return None
    val = raw.strip()
    if val == "true":
        return True
    if val == "false":
        return False
    return None


def parse_annotations(
    raw: str | None,
    obj_consts: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    if not raw:
        return {}
    stripped = raw.strip()
    if stripped.startswith("{"):
        props = extract_object_props(stripped, obj_consts=obj_consts)
    elif obj_consts and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", stripped):
        props = obj_consts.get(stripped, {})
    else:
        return {}
    out: dict[str, Any] = {}
    for key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
        bval = _parse_bool(props.get(key))
        if bval is not None:
            out[key] = bval
    return out


def _extract_zod_describe(expr: str) -> str | None:
    """Extract a static string literal passed to `.describe(...)` in a Zod chain."""
    idx = expr.find(".describe(")
    while idx != -1:
        open_idx = expr.find("(", idx)
        close_idx = find_matching(expr, open_idx, "(", ")", mode=LexMode.TS)
        if close_idx != -1:
            inner = expr[open_idx + 1 : close_idx].strip()
            val = eval_string_expr(inner)
            if val:
                return val
        idx = expr.find(".describe(", idx + 10)
    return None


def _extract_zod_default(expr: str) -> tuple[bool, Any]:
    """Extract a static literal passed to `.default(...)` in a Zod chain."""
    idx = expr.find(".default(")
    if idx == -1:
        return False, None
    open_idx = expr.find("(", idx)
    close_idx = find_matching(expr, open_idx, "(", ")", mode=LexMode.TS)
    if close_idx == -1:
        return False, None
    inner = expr[open_idx + 1 : close_idx].strip()
    sval = eval_string_expr(inner)
    if sval is not None:
        return True, sval
    bval = _parse_bool(inner)
    if bval is not None:
        return True, bval
    if inner == "null":
        return True, None
    if inner == "[]":
        return True, []
    if inner == "{}":
        return True, {}
    if re.fullmatch(r"-?\d+", inner):
        return True, int(inner)
    if re.fullmatch(r"-?\d+\.\d+", inner):
        return True, float(inner)
    return False, None


def _extract_zod_enum(expr: str, zkind: str) -> list[Any] | None:
    """Extract static values from z.enum([...]) or z.literal(val)."""
    m = re.match(rf"z\s*\.\s*{re.escape(zkind)}\s*\(", expr)
    if not m:
        return None
    open_idx = m.end() - 1
    close_idx = find_matching(expr, open_idx, "(", ")", mode=LexMode.TS)
    if close_idx == -1:
        return None
    inner = expr[open_idx + 1 : close_idx].strip()
    if zkind == "enum" and inner.startswith("[") and inner.endswith("]"):
        vals: list[Any] = []
        for item in split_top_level(inner[1:-1], sep=",", mode=LexMode.TS):
            sval = eval_string_expr(item)
            if sval is None:
                return None
            vals.append(sval)
        return vals or None
    if zkind == "literal":
        sval = eval_string_expr(inner)
        if sval is not None:
            return [sval]
        bval = _parse_bool(inner)
        if bval is not None:
            return [bval]
        if re.fullmatch(r"-?\d+", inner):
            return [int(inner)]
        if re.fullmatch(r"-?\d+\.\d+", inner):
            return [float(inner)]
    return None


def _zod_object_to_json_schema(obj_body: str) -> dict[str, Any]:
    """Convert a z.object({ ... }) inner object literal into a best-effort JSON Schema."""
    props_raw = extract_object_props(obj_body)
    properties: dict[str, Any] = {}
    required: list[str] = []
    for key, val in props_raw.items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
            continue
        prop: dict[str, Any] = {}
        zmatch = re.match(r"z\s*\.\s*(?:coerce\s*\.\s*)?([A-Za-z]+)\s*\(", val)
        if zmatch:
            zkind = zmatch.group(1)
            mapped = _ZOD_TYPE_MAP.get(zkind)
            if zkind == "number" and re.search(r"\.\s*int\s*\(", val):
                prop["type"] = "integer"
            elif mapped:
                prop["type"] = mapped
            elif zkind == "union":
                prop["anyOf"] = []
            elif zkind not in ("any", "unknown"):
                prop["type"] = "string"
            if zkind in ("enum", "literal"):
                enum_vals = _extract_zod_enum(val, zkind)
                if enum_vals is not None:
                    prop["enum"] = enum_vals
        else:
            prop["type"] = "string"

        desc = _extract_zod_describe(val)
        if desc:
            prop["description"] = desc

        has_default, default_val = _extract_zod_default(val)
        if has_default:
            prop["default"] = default_val

        is_optional = ".optional(" in val or ".default(" in val or ".nullish(" in val
        if not is_optional:
            required.append(key)
        properties[key] = prop
    return {"type": "object", "properties": properties, "required": required}


def _infer_standard_prop_type(raw_val: str) -> str | None:
    """Infer JSON Schema type from Valibot, TypeBox, or ArkType property expressions."""
    cur = raw_val.strip()
    for _ in range(3):
        wm = _STD_WRAPPER_RE.match(cur)
        if not wm:
            break
        open_idx = wm.end() - 1
        close_idx = find_matching(cur, open_idx, "(", ")", mode=LexMode.TS)
        if close_idx == -1:
            break
        args = split_top_level(cur[open_idx + 1 : close_idx], sep=",", mode=LexMode.TS)
        if not args or not args[0].strip():
            break
        cur = args[0].strip()

    vm = re.match(r"^v\.([a-zA-Z]+)\s*\(", cur)
    if vm and vm.group(1) in _VALIBOT_TYPE_MAP:
        return _VALIBOT_TYPE_MAP[vm.group(1)]

    tm = re.match(r"^Type\.([A-Za-z]+)\s*\(", cur)
    if tm and tm.group(1) in _TYPEBOX_TYPE_MAP:
        return _TYPEBOX_TYPE_MAP[tm.group(1)]

    ark_str = eval_string_expr(cur)
    if ark_str:
        lower = ark_str.strip().lower()
        if lower.endswith("[]"):
            return "array"
        if "integer" in lower:
            return "integer"
        if "number" in lower:
            return "number"
        if "boolean" in lower:
            return "boolean"
        if "string" in lower:
            return "string"
        if "object" in lower:
            return "object"
    return None


def _parse_standard_object_builder(s: str) -> dict[str, Any] | None:
    """Parse best-effort object keys from v.object({...}), type({...}), or Type.Object({...})."""
    m = _STD_SCHEMA_OBJ_RE.match(s)
    if not m:
        return None
    open_idx = m.end() - 1
    close_idx = find_matching(s, open_idx, "(", ")", mode=LexMode.TS)
    if close_idx == -1:
        return None
    inner = s[open_idx + 1 : close_idx].strip()
    if not inner.startswith("{"):
        return None
    props_raw = extract_object_props(inner)
    properties: dict[str, Any] = {}
    required: list[str] = []
    for raw_key, raw_val in props_raw.items():
        clean_key = raw_key.rstrip("?").strip()
        if not clean_key:
            continue
        inferred = _infer_standard_prop_type(raw_val)
        properties[clean_key] = {"type": inferred} if inferred else {}
        is_opt = raw_key.endswith("?") or "v.optional(" in raw_val or "Type.Optional(" in raw_val
        if not is_opt:
            required.append(clean_key)
    return {"type": "object", "properties": properties, "required": required}


def _unwrap_schema_helper(s: str) -> str | None:
    """Unwrap helpers like fromJsonSchema<T>(expr) or jsonSchema2020(expr)."""
    for helper in _SCHEMA_HELPER_NAMES:
        if not s.startswith(helper):
            continue
        after_name = s[len(helper) :]
        if after_name and (after_name[0].isalnum() or after_name[0] in ("_", "$")):
            continue
        i = 0
        n = len(after_name)
        while i < n and after_name[i].isspace():
            i += 1
        if i < n and after_name[i] == "<":
            depth = 1
            i += 1
            while i < n and depth > 0:
                ch = after_name[i]
                if ch == "<":
                    depth += 1
                elif ch == ">":
                    depth -= 1
                i += 1
            if depth != 0:
                continue
            while i < n and after_name[i].isspace():
                i += 1
        if i < n and after_name[i] == "(":
            open_idx = len(helper) + i
            close_idx = find_matching(s, open_idx, "(", ")", mode=LexMode.TS)
            if close_idx != -1:
                args = split_top_level(s[open_idx + 1 : close_idx], sep=",", mode=LexMode.TS)
                if args and args[0].strip():
                    return args[0].strip()
    return None


def parse_input_schema(
    raw: str | None,
    zod_consts: dict[str, dict[str, Any]],
    obj_raw_consts: dict[str, str] | None = None,
    obj_consts: dict[str, dict[str, str]] | None = None,
    str_consts: dict[str, str] | None = None,
    _depth: int = 0,
) -> dict[str, Any] | None:
    if not raw or _depth > 4:
        return None
    s = raw.strip()
    if not s:
        return None
    unwrapped = _unwrap_schema_helper(s)
    if unwrapped is not None and unwrapped != s:
        return parse_input_schema(
            unwrapped,
            zod_consts,
            obj_raw_consts=obj_raw_consts,
            obj_consts=obj_consts,
            str_consts=str_consts,
            _depth=_depth + 1,
        )

    std_obj = _parse_standard_object_builder(s)
    if std_obj is not None:
        return std_obj

    ref_match = re.fullmatch(r"([A-Za-z_$][A-Za-z0-9_$]*)(?:\.shape)?", s)
    if ref_match:
        ref_name = ref_match.group(1)
        if ref_name in zod_consts:
            return zod_consts[ref_name]
        if obj_raw_consts and ref_name in obj_raw_consts:
            return parse_input_schema(
                obj_raw_consts[ref_name],
                zod_consts,
                obj_raw_consts=obj_raw_consts,
                obj_consts=obj_consts,
                str_consts=str_consts,
                _depth=_depth + 1,
            )

    wrap_match = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*\s*\((.*)\)\s*$", s, re.DOTALL)
    if wrap_match and not s.startswith("z."):
        inner = wrap_match.group(1).strip()
        inner_ref = re.fullmatch(r"([A-Za-z_$][A-Za-z0-9_$]*)(?:\.shape)?", inner)
        if inner_ref:
            inner_name = inner_ref.group(1)
            if inner_name in zod_consts:
                return zod_consts[inner_name]
            if obj_raw_consts and inner_name in obj_raw_consts:
                return parse_input_schema(
                    obj_raw_consts[inner_name],
                    zod_consts,
                    obj_raw_consts=obj_raw_consts,
                    obj_consts=obj_consts,
                    str_consts=str_consts,
                    _depth=_depth + 1,
                )
        if inner.startswith("{") and _HAS_ZOD_RE.search(inner):
            return _zod_object_to_json_schema(inner)

    if s.startswith("z.object("):
        open_idx = s.find("(")
        close_idx = find_matching(s, open_idx, "(", ")", mode=LexMode.TS)
        if close_idx != -1:
            inner = s[open_idx + 1 : close_idx].strip()
            if inner.startswith("{"):
                return _zod_object_to_json_schema(inner)
        return {"type": "object", "properties": {}, "required": []}

    if s.startswith("{") and s.endswith("}"):
        props = extract_object_props(s, obj_consts=obj_consts)
        if props.get("type") and eval_string_expr(props["type"], str_consts) == "object":
            schema: dict[str, Any] = {"type": "object"}
            if "additionalProperties" in props:
                bval = _parse_bool(props["additionalProperties"])
                if bval is not None:
                    schema["additionalProperties"] = bval
            if "properties" in props and props["properties"].startswith("{"):
                js_props: dict[str, Any] = {}
                for p_name, p_val in extract_object_props(
                    props["properties"], obj_consts=obj_consts
                ).items():
                    if p_val.startswith("{"):
                        sub = extract_object_props(p_val, obj_consts=obj_consts)
                        p_obj: dict[str, Any] = {}
                        tval = eval_string_expr(sub.get("type", ""), str_consts)
                        if tval:
                            p_obj["type"] = tval
                        dval = eval_string_expr(sub.get("description", ""), str_consts)
                        if dval:
                            p_obj["description"] = dval
                        if "enum" in sub:
                            enum_raw = sub["enum"].strip()
                            if enum_raw.startswith("[") and enum_raw.endswith("]"):
                                items = split_top_level(enum_raw[1:-1], sep=",", mode=LexMode.TS)
                                resolved_items = [
                                    eval_string_expr(it, str_consts) or it.strip()
                                    for it in items
                                    if it.strip()
                                ]
                                p_obj["enum"] = resolved_items
                            else:
                                p_obj["enum"] = [enum_raw]
                        for schema_kw in ("anyOf", "oneOf", "allOf", "$ref", "const"):
                            if schema_kw in sub:
                                p_obj[schema_kw] = (
                                    eval_string_expr(sub[schema_kw], str_consts)
                                    or sub[schema_kw].strip()
                                )
                        if "x-mcp-header" in sub:
                            hdr_raw = sub["x-mcp-header"].strip()
                            hdr_val = eval_string_expr(hdr_raw, str_consts)
                            p_obj["x-mcp-header"] = hdr_val if hdr_val is not None else None
                        if "additionalProperties" in sub:
                            sub_ap = _parse_bool(sub["additionalProperties"])
                            if sub_ap is not None:
                                p_obj["additionalProperties"] = sub_ap
                        js_props[p_name] = p_obj
                    else:
                        js_props[p_name] = {}
                schema["properties"] = js_props
            return schema
        if _HAS_ZOD_RE.search(s):
            return _zod_object_to_json_schema(s)
        if not props:
            return {"type": "object", "properties": {}, "required": []}
    return None


def parse_output_schema(
    raw: str | None,
    zod_consts: dict[str, dict[str, Any]],
    obj_raw_consts: dict[str, str] | None = None,
    obj_consts: dict[str, dict[str, str]] | None = None,
    str_consts: dict[str, str] | None = None,
) -> Any:
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None
    if s == "null":
        return "null"
    return parse_input_schema(
        s,
        zod_consts,
        obj_raw_consts=obj_raw_consts,
        obj_consts=obj_consts,
        str_consts=str_consts,
    )


def collect_local_consts(
    clean: str,
) -> tuple[
    dict[str, str],
    dict[str, dict[str, str]],
    dict[str, dict[str, Any]],
    dict[str, list[str]],
    dict[str, str],
]:
    str_consts: dict[str, str] = {}
    for m in _CONST_STR_RE.finditer(clean):
        var_name, quote, inner = m.group(1), m.group(2), m.group(3)
        if quote == "`" and "${" in inner:
            continue
        str_consts.setdefault(var_name, _unescape_js_string(inner))
    for m in _CONST_TEMPLATE_STR_RE.finditer(clean):
        var_name, inner = m.group(1), m.group(2)
        if "${" in inner:
            continue
        str_consts.setdefault(var_name, _unescape_js_string(inner))

    zod_consts: dict[str, dict[str, Any]] = {}
    for m in _CONST_ZOD_RE.finditer(clean):
        var_name = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.TS)
        if close_idx != -1:
            inner = clean[open_idx + 1 : close_idx].strip()
            if inner.startswith("{"):
                zod_consts[var_name] = _zod_object_to_json_schema(inner)

    obj_consts: dict[str, dict[str, str]] = {}
    obj_raw_consts: dict[str, str] = {}
    for m in _CONST_OBJ_RE.finditer(clean):
        var_name = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "{", "}", mode=LexMode.TS)
        if close_idx != -1:
            raw_obj = clean[open_idx : close_idx + 1]
            obj_raw_consts.setdefault(var_name, raw_obj)
            obj_consts.setdefault(var_name, extract_object_props(raw_obj))

    arr_consts: dict[str, list[str]] = {}
    for m in _CONST_ARR_RE.finditer(clean):
        var_name = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "[", "]", mode=LexMode.TS)
        if close_idx != -1:
            items = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.TS)
            arr_consts.setdefault(var_name, items)

    return str_consts, obj_consts, zod_consts, arr_consts, obj_raw_consts
