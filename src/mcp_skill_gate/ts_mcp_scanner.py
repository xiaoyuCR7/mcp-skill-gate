"""Zero-dependency TypeScript/JavaScript MCP tool extractor (Layer 0 static scan)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from mcp_skill_gate.config import path_is_ignored
from mcp_skill_gate.models import Finding, Severity, ToolSpec

TS_JS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"})

TS_IGNORED_DIRS = frozenset({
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
})

TS_TEST_DIRS = frozenset({"tests", "test", "__tests__", "snapshots", "__snapshots__"})

MAX_TS_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB

_DEPRECATED_TS_SSE_RE = re.compile(r"\bSSEServerTransport\b")
_REGISTER_TOOL_RE = re.compile(r"\b[A-Za-z_$][A-Za-z0-9_$]*\.registerTool\s*\(")
_TOOL_CALL_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.tool\s*\(")
_LIST_TOOLS_HANDLER_RE = re.compile(
    r"\bsetRequestHandler\s*\(\s*ListToolsRequestSchema\s*,"
)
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
_TOOL_NAME_FILTER_RE = re.compile(r"(?:\.registerTool|\.tool|ListToolsRequestSchema)")
_NON_TOOL_RECEIVERS = frozenset({
    "console", "math", "json", "object", "array", "string", "promise",
    "path", "fs", "process", "zod", "z", "expect", "assert", "it", "describe", "test",
})
_REGEX_PRECEDING_CHARS = frozenset("([,{;:=!?&|^~+-%<>\n")
_REGEX_PRECEDING_KEYWORDS = frozenset({
    "return", "case", "throw", "in", "of", "typeof", "void", "delete", "await", "yield",
})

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


def _is_skipped_ts_file(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower.endswith((".d.ts", ".d.mts", ".d.cts", ".min.js", ".min.mjs", ".min.cjs")):
        return True
    if any(
        name_lower.endswith(suffix)
        for suffix in (".test.ts", ".test.tsx", ".test.js", ".test.jsx", ".spec.ts", ".spec.js")
    ):
        return True
    return False


def iter_ts_js_files(root: Path) -> list[Path]:
    """Safely walk TS/JS source files without following symlinks."""
    if root.is_file():
        if root.suffix.lower() in TS_JS_EXTENSIONS and not _is_skipped_ts_file(root):
            return [root]
        return []

    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in TS_IGNORED_DIRS and d not in TS_TEST_DIRS
        )
        base = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base / fname
            if fpath.suffix.lower() not in TS_JS_EXTENSIONS:
                continue
            if _is_skipped_ts_file(fpath):
                continue
            files.append(fpath)
    return files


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


def _mask_comments(src: str) -> str:
    """Replace // and /* */ comments with spaces while preserving line numbers, strings, regex."""
    out: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]
        # String or template literal
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                c = src[i]
                if c == "*" and i + 1 < n and src[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        # Regex literal
        if ch == "/" and _can_start_regex(src, i):
            end = _skip_regex_literal(src, i)
            if end != -1:
                out.append(src[i:end])
                i = end
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching(src: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Find matching closing delimiter starting at open_idx, ignoring strings and regexes."""
    depth = 0
    n = len(src)
    i = open_idx
    while i < n:
        ch = src[i]
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue
        if ch == "/" and _can_start_regex(src, i):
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


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split text on sep at depth 0, respecting string and regex literals."""
    parts: list[str] = []
    start = 0
    depth_paren = 0
    depth_brace = 0
    depth_bracket = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue
        if ch == "/" and _can_start_regex(text, i):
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
        elif (
            ch == sep
            and depth_paren == 0
            and depth_brace == 0
            and depth_bracket == 0
        ):
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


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


def _unescape_js_string(raw: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            cp = int(match.group(1)[2:-1], 16)
            return chr(cp) if 0 <= cp <= 0x10FFFF else match.group(0)
        if match.group(2):
            return chr(int(match.group(2)[1:], 16))
        if match.group(3):
            return chr(int(match.group(3)[1:], 16))
        simple = match.group(4)
        return _JS_SIMPLE_ESCAPES.get(simple, match.group(0))

    return _JS_ESCAPE_RE.sub(_repl, raw)


def _eval_string_expr(expr: str, str_consts: dict[str, str] | None = None) -> str | None:
    """Resolve a JS/TS string literal, concatenated literals, or simple const reference."""
    s = expr.strip()
    if not s:
        return None
    if str_consts and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", s):
        return str_consts.get(s)

    parts = _split_top_level(s, sep="+")
    if len(parts) > 1:
        resolved: list[str] = []
        for part in parts:
            val = _eval_string_expr(part, str_consts)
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


def _extract_object_props(
    obj_text: str,
    obj_consts: dict[str, dict[str, str]] | None = None,
) -> dict[str, str]:
    """Extract top-level key -> raw value expression mapping from a JS/TS object literal."""
    body = obj_text.strip()
    if body.startswith("{") and body.endswith("}"):
        body = body[1:-1]
    props: dict[str, str] = {}
    for entry in _split_top_level(body, sep=","):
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


def _parse_annotations(
    raw: str | None,
    obj_consts: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    if not raw:
        return {}
    stripped = raw.strip()
    if stripped.startswith("{"):
        props = _extract_object_props(stripped, obj_consts=obj_consts)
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
        close_idx = _find_matching(expr, open_idx, "(", ")")
        if close_idx != -1:
            inner = expr[open_idx + 1 : close_idx].strip()
            val = _eval_string_expr(inner)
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
    close_idx = _find_matching(expr, open_idx, "(", ")")
    if close_idx == -1:
        return False, None
    inner = expr[open_idx + 1 : close_idx].strip()
    sval = _eval_string_expr(inner)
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
    close_idx = _find_matching(expr, open_idx, "(", ")")
    if close_idx == -1:
        return None
    inner = expr[open_idx + 1 : close_idx].strip()
    if zkind == "enum" and inner.startswith("[") and inner.endswith("]"):
        vals: list[Any] = []
        for item in _split_top_level(inner[1:-1], sep=","):
            sval = _eval_string_expr(item)
            if sval is None:
                return None
            vals.append(sval)
        return vals or None
    if zkind == "literal":
        sval = _eval_string_expr(inner)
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
    props_raw = _extract_object_props(obj_body)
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


_HAS_ZOD_RE = re.compile(r"\bz\s*\.")
_STD_SCHEMA_OBJ_RE = re.compile(r"^(?:v\.object|type|Type\.Object)\s*\(")
_SCHEMA_HELPER_NAMES = (
    "fromJsonSchema",
    "jsonSchema2020",
    "zodToJsonSchema",
    "toJsonSchema",
    "toStandardJsonSchema",
)
_CTX_PARAM = r"(?:_?ctx|_?context|_?extra)(?:\s*:\s*[^)=,]+)?\s*"
_ZERO_ARG_HANDLER_RE = re.compile(
    rf"^(?:async\s+)?(?:"
    rf"\(\s*(?:{_CTX_PARAM})?\)\s*(?::[^=]+)?=>|"
    rf"(?:_?ctx|_?context|_?extra)\s*=>|"
    rf"function(?:\s+[A-Za-z_$][A-Za-z0-9_$]*)?\s*\(\s*(?:{_CTX_PARAM})?\)"
    rf")"
)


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


def _infer_standard_prop_type(raw_val: str) -> str | None:
    """Infer JSON Schema type from Valibot, TypeBox, or ArkType property expressions."""
    cur = raw_val.strip()
    for _ in range(3):
        wm = _STD_WRAPPER_RE.match(cur)
        if not wm:
            break
        open_idx = wm.end() - 1
        close_idx = _find_matching(cur, open_idx, "(", ")")
        if close_idx == -1:
            break
        args = _split_top_level(cur[open_idx + 1 : close_idx], sep=",")
        if not args or not args[0].strip():
            break
        cur = args[0].strip()

    vm = re.match(r"^v\.([a-zA-Z]+)\s*\(", cur)
    if vm and vm.group(1) in _VALIBOT_TYPE_MAP:
        return _VALIBOT_TYPE_MAP[vm.group(1)]

    tm = re.match(r"^Type\.([A-Za-z]+)\s*\(", cur)
    if tm and tm.group(1) in _TYPEBOX_TYPE_MAP:
        return _TYPEBOX_TYPE_MAP[tm.group(1)]

    ark_str = _eval_string_expr(cur)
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
    close_idx = _find_matching(s, open_idx, "(", ")")
    if close_idx == -1:
        return None
    inner = s[open_idx + 1 : close_idx].strip()
    if not inner.startswith("{"):
        return None
    props_raw = _extract_object_props(inner)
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
            close_idx = _find_matching(s, open_idx, "(", ")")
            if close_idx != -1:
                args = _split_top_level(s[open_idx + 1 : close_idx], sep=",")
                if args and args[0].strip():
                    return args[0].strip()
    return None


def _is_zero_arg_handler(raw: str) -> bool:
    return bool(_ZERO_ARG_HANDLER_RE.match(raw.strip()))


def _parse_input_schema(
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
        return _parse_input_schema(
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
            return _parse_input_schema(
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
                return _parse_input_schema(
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
        close_idx = _find_matching(s, open_idx, "(", ")")
        if close_idx != -1:
            inner = s[open_idx + 1 : close_idx].strip()
            if inner.startswith("{"):
                return _zod_object_to_json_schema(inner)
        return {"type": "object", "properties": {}, "required": []}

    if s.startswith("{") and s.endswith("}"):
        props = _extract_object_props(s, obj_consts=obj_consts)
        if props.get("type") and _eval_string_expr(props["type"], str_consts) == "object":
            schema: dict[str, Any] = {"type": "object"}
            if "additionalProperties" in props:
                bval = _parse_bool(props["additionalProperties"])
                if bval is not None:
                    schema["additionalProperties"] = bval
            if "properties" in props and props["properties"].startswith("{"):
                js_props: dict[str, Any] = {}
                for p_name, p_val in _extract_object_props(
                    props["properties"], obj_consts=obj_consts
                ).items():
                    if p_val.startswith("{"):
                        sub = _extract_object_props(p_val, obj_consts=obj_consts)
                        p_obj: dict[str, Any] = {}
                        tval = _eval_string_expr(sub.get("type", ""), str_consts)
                        if tval:
                            p_obj["type"] = tval
                        dval = _eval_string_expr(sub.get("description", ""), str_consts)
                        if dval:
                            p_obj["description"] = dval
                        if "enum" in sub:
                            enum_raw = sub["enum"].strip()
                            if enum_raw.startswith("[") and enum_raw.endswith("]"):
                                items = _split_top_level(enum_raw[1:-1], sep=",")
                                resolved_items = [
                                    _eval_string_expr(it, str_consts) or it.strip()
                                    for it in items
                                    if it.strip()
                                ]
                                p_obj["enum"] = resolved_items
                            else:
                                p_obj["enum"] = [enum_raw]
                        for schema_kw in ("anyOf", "oneOf", "allOf", "$ref", "const"):
                            if schema_kw in sub:
                                p_obj[schema_kw] = (
                                    _eval_string_expr(sub[schema_kw], str_consts)
                                    or sub[schema_kw].strip()
                                )
                        if "x-mcp-header" in sub:
                            hdr_raw = sub["x-mcp-header"].strip()
                            hdr_val = _eval_string_expr(hdr_raw, str_consts)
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


def _parse_output_schema(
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
    return _parse_input_schema(
        s,
        zod_consts,
        obj_raw_consts=obj_raw_consts,
        obj_consts=obj_consts,
        str_consts=str_consts,
    )


def _collect_local_consts(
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
        close_idx = _find_matching(clean, open_idx, "(", ")")
        if close_idx != -1:
            inner = clean[open_idx + 1 : close_idx].strip()
            if inner.startswith("{"):
                zod_consts[var_name] = _zod_object_to_json_schema(inner)

    obj_consts: dict[str, dict[str, str]] = {}
    obj_raw_consts: dict[str, str] = {}
    for m in _CONST_OBJ_RE.finditer(clean):
        var_name = m.group(1)
        open_idx = m.end() - 1
        close_idx = _find_matching(clean, open_idx, "{", "}")
        if close_idx != -1:
            raw_obj = clean[open_idx : close_idx + 1]
            obj_raw_consts.setdefault(var_name, raw_obj)
            obj_consts.setdefault(var_name, _extract_object_props(raw_obj))

    arr_consts: dict[str, list[str]] = {}
    for m in _CONST_ARR_RE.finditer(clean):
        var_name = m.group(1)
        open_idx = m.end() - 1
        close_idx = _find_matching(clean, open_idx, "[", "]")
        if close_idx != -1:
            items = _split_top_level(clean[open_idx + 1 : close_idx], sep=",")
            arr_consts.setdefault(var_name, items)

    return str_consts, obj_consts, zod_consts, arr_consts, obj_raw_consts


def _line_of(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def extract_ts_tools(raw: str, rel_path: str, *, _clean: str | None = None) -> list[ToolSpec]:
    """Extract ToolSpec definitions from a TypeScript/JavaScript source string."""
    if not _TOOL_NAME_FILTER_RE.search(raw):
        return []

    clean = _clean if _clean is not None else _mask_comments(raw.replace("\r\n", "\n"))
    str_consts, obj_consts, zod_consts, arr_consts, obj_raw_consts = _collect_local_consts(clean)
    tools: list[ToolSpec] = []
    seen_keys: set[tuple[str, int]] = set()

    def _append(spec: ToolSpec) -> None:
        key = (spec.name, spec.line or 0)
        if key not in seen_keys:
            seen_keys.add(key)
            tools.append(spec)

    # 1. server.registerTool(name, config, handler)
    for m in _REGISTER_TOOL_RE.finditer(clean):
        open_idx = m.end() - 1
        close_idx = _find_matching(clean, open_idx, "(", ")")
        if close_idx == -1:
            continue
        args = _split_top_level(clean[open_idx + 1 : close_idx], sep=",")
        if len(args) < 2:
            continue
        tool_name = _eval_string_expr(args[0], str_consts)
        if not tool_name:
            continue
        cfg_raw = args[1].strip()
        if cfg_raw.startswith("{"):
            props = _extract_object_props(cfg_raw, obj_consts=obj_consts)
        elif re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", cfg_raw) and cfg_raw in obj_consts:
            props = obj_consts[cfg_raw]
        else:
            props = {}
        title = _eval_string_expr(props.get("title", ""), str_consts)
        desc = _eval_string_expr(props.get("description", ""), str_consts) or ""
        input_schema = _parse_input_schema(
            props.get("inputSchema"),
            zod_consts,
            obj_raw_consts=obj_raw_consts,
            obj_consts=obj_consts,
            str_consts=str_consts,
        )
        if (
            input_schema is None
            and "inputSchema" not in props
            and len(args) >= 3
            and _is_zero_arg_handler(args[2])
        ):
            input_schema = {"type": "object", "properties": {}, "required": []}
        output_schema = _parse_output_schema(
            props.get("outputSchema"),
            zod_consts,
            obj_raw_consts=obj_raw_consts,
            obj_consts=obj_consts,
            str_consts=str_consts,
        )
        annotations = _parse_annotations(props.get("annotations"), obj_consts=obj_consts)
        _append(
            ToolSpec(
                name=tool_name.strip(),
                description=desc.strip(),
                input_schema=input_schema,
                path=rel_path,
                line=_line_of(clean, m.start()),
                source="typescript",
                annotations=annotations,
                title=title.strip() if title else None,
                output_schema=output_schema,
            )
        )

    # 2. server.tool(name, [desc,] [zodShape,] [annotations,] handler)
    for m in _TOOL_CALL_RE.finditer(clean):
        if m.group(1).lower() in _NON_TOOL_RECEIVERS:
            continue
        open_idx = m.end() - 1
        close_idx = _find_matching(clean, open_idx, "(", ")")
        if close_idx == -1:
            continue
        args = _split_top_level(clean[open_idx + 1 : close_idx], sep=",")
        if len(args) < 2:
            continue
        tool_name = _eval_string_expr(args[0], str_consts)
        if not tool_name:
            continue
        desc = ""
        input_schema: dict[str, Any] | None = None
        annotations: dict[str, Any] = {}
        middle = args[1:-1] if len(args) >= 3 else []
        for arg in middle:
            s = arg.strip()
            str_val = _eval_string_expr(s, str_consts)
            if str_val is not None and not desc:
                desc = str_val
                continue
            cand_ann = _parse_annotations(s, obj_consts=obj_consts)
            if cand_ann and not annotations:
                annotations = cand_ann
                continue
            if input_schema is None:
                parsed_schema = _parse_input_schema(
                    s,
                    zod_consts,
                    obj_raw_consts=obj_raw_consts,
                    obj_consts=obj_consts,
                    str_consts=str_consts,
                )
                if parsed_schema is not None:
                    input_schema = parsed_schema
                    continue
        if input_schema is None and _is_zero_arg_handler(args[-1]):
            input_schema = {"type": "object", "properties": {}, "required": []}
        _append(
            ToolSpec(
                name=tool_name.strip(),
                description=desc.strip(),
                input_schema=input_schema,
                path=rel_path,
                line=_line_of(clean, m.start()),
                source="typescript",
                annotations=annotations,
            )
        )

    # 3. server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [...] | TOOLS }))
    for m in _LIST_TOOLS_HANDLER_RE.finditer(clean):
        open_idx = clean.find("(", m.start())
        close_idx = _find_matching(clean, open_idx, "(", ")")
        if close_idx == -1:
            continue
        handler_body = clean[open_idx:close_idx]
        candidate_groups: list[tuple[int, list[str]]] = []

        for tmatch in re.finditer(r"\btools\s*:\s*\[", handler_body):
            arr_start = tmatch.end() - 1
            arr_end = _find_matching(handler_body, arr_start, "[", "]")
            if arr_end != -1:
                items = _split_top_level(handler_body[arr_start + 1 : arr_end], sep=",")
                candidate_groups.append((open_idx + tmatch.start(), items))

        for tmatch in re.finditer(r"\btools\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)", handler_body):
            ref_name = tmatch.group(1)
            if ref_name in arr_consts:
                candidate_groups.append((open_idx + tmatch.start(), arr_consts[ref_name]))

        for tmatch in re.finditer(r"\{\s*tools\s*\}", handler_body):
            if "tools" in arr_consts:
                candidate_groups.append((open_idx + tmatch.start(), arr_consts["tools"]))

        for abs_pos, items in candidate_groups:
            for item in items:
                s = item.strip()
                if s.startswith("{"):
                    props = _extract_object_props(s, obj_consts=obj_consts)
                elif re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", s) and s in obj_consts:
                    props = obj_consts[s]
                else:
                    continue
                tool_name = _eval_string_expr(props.get("name", ""), str_consts)
                if not tool_name:
                    continue
                title = _eval_string_expr(props.get("title", ""), str_consts)
                desc = _eval_string_expr(props.get("description", ""), str_consts) or ""
                input_schema = _parse_input_schema(
                    props.get("inputSchema"),
                    zod_consts,
                    obj_raw_consts=obj_raw_consts,
                    obj_consts=obj_consts,
                    str_consts=str_consts,
                )
                output_schema = _parse_output_schema(
                    props.get("outputSchema"),
                    zod_consts,
                    obj_raw_consts=obj_raw_consts,
                    obj_consts=obj_consts,
                    str_consts=str_consts,
                )
                annotations = _parse_annotations(props.get("annotations"), obj_consts=obj_consts)
                _append(
                    ToolSpec(
                        name=tool_name.strip(),
                        description=desc.strip(),
                        input_schema=input_schema,
                        path=rel_path,
                        line=_line_of(clean, abs_pos),
                        source="typescript",
                        annotations=annotations,
                        title=title.strip() if title else None,
                        output_schema=output_schema,
                    )
                )

    return tools


def scan_ts_js_mcp_files(
    target: Path,
    *,
    ignore_paths: list[str] | None = None,
) -> tuple[list[ToolSpec], list[Finding]]:
    """Scan TypeScript/JavaScript files under target for MCP tools and SSE deprecations."""
    tools: list[ToolSpec] = []
    findings: list[Finding] = []

    for fpath in iter_ts_js_files(target):
        try:
            rel_path = fpath.relative_to(target).as_posix() if target.is_dir() else fpath.name
        except ValueError:
            rel_path = fpath.as_posix()

        if path_is_ignored(rel_path, ignore_paths):
            continue

        try:
            st = fpath.stat()
            if st.st_size > MAX_TS_FILE_BYTES:
                continue
            raw_bytes = fpath.read_bytes()
        except OSError:
            continue

        if b"\x00" in raw_bytes[:4096]:
            continue

        try:
            raw = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            findings.append(
                Finding(
                    rule_id="MCP_ENCODING",
                    severity=Severity.ERROR,
                    category="mcp",
                    message=f"TS/JS file is not valid UTF-8: {exc}",
                    path=rel_path,
                )
            )
            continue

        clean = _mask_comments(raw.replace("\r\n", "\n"))
        sse_match = _DEPRECATED_TS_SSE_RE.search(clean)
        if sse_match:
            sse_line = _line_of(clean, sse_match.start())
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
                    line=sse_line,
                    suggestion="Migrate from SSEServerTransport to StreamableHTTPServerTransport.",
                )
            )

        tools.extend(extract_ts_tools(raw, rel_path, _clean=clean))

    return tools, findings
