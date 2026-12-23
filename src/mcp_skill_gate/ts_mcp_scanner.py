"""Zero-dependency TypeScript/JavaScript MCP tool extractor (Layer 0 static scan)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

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
    r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*\{"
)
_CONST_STR_RE = re.compile(
    r"""\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(['"`])((?:\\.|(?!\2).)*?)\2"""
)
_CONST_ZOD_RE = re.compile(
    r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*z\.object\s*\("
)
_ZOD_FIELD_RE = re.compile(
    r"""(?:^|[,{\n])\s*(?:(['"])([A-Za-z0-9_.-]+)\1|([A-Za-z_$][A-Za-z0-9_$]*))\s*:\s*z\.([a-zA-Z]+)([^,\n}]*)"""
)
_PROP_KEY_RE = re.compile(
    r"""(?:^|[,{\n])\s*(?:(['"])([A-Za-z0-9_.-]+)\1|([A-Za-z_$][A-Za-z0-9_$]*))\s*:"""
)
_TOOL_NAME_FILTER_RE = re.compile(r"(?:\.registerTool|\.tool|ListToolsRequestSchema)")
_NON_TOOL_RECEIVERS = frozenset({
    "console", "math", "json", "object", "array", "string", "promise",
    "path", "fs", "process", "zod", "z", "expect", "assert", "it", "describe", "test",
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


def _mask_comments(src: str) -> str:
    """Replace // and /* */ comments with spaces while preserving line numbers and strings."""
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
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching(src: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Find matching closing delimiter starting at open_idx, ignoring strings."""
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
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split text on sep at bracket/brace/paren depth 0, respecting string literals."""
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


def _unescape_js_string(raw: str) -> str:
    return (
        raw.replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
        .replace('\\"', '"')
        .replace("\\'", "'")
        .replace("\\\\", "\\")
    )


def _eval_string_expr(expr: str, str_consts: dict[str, str] | None = None) -> str | None:
    """Resolve a JS/TS string literal, concatenated literals, or simple const reference."""
    s = expr.strip()
    if not s:
        return None
    if str_consts and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", s):
        return str_consts.get(s)

    # Split on top-level '+' to handle "line 1 " + "line 2"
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
            return None
        return _unescape_js_string(inner)
    return None


def _extract_object_props(obj_text: str) -> dict[str, str]:
    """Extract top-level key -> raw value expression mapping from a JS/TS object literal."""
    body = obj_text.strip()
    if body.startswith("{") and body.endswith("}"):
        body = body[1:-1]
    props: dict[str, str] = {}
    for entry in _split_top_level(body, sep=","):
        if not entry or entry.startswith("..."):
            continue
        # Find first top-level ':'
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
            # Shorthand property like `{ inputSchema }`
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


def _parse_annotations(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    stripped = raw.strip()
    if not stripped.startswith("{"):
        return {}
    props = _extract_object_props(stripped)
    out: dict[str, Any] = {}
    for key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
        bval = _parse_bool(props.get(key))
        if bval is not None:
            out[key] = bval
    return out


def _zod_object_to_json_schema(obj_body: str) -> dict[str, Any]:
    """Convert a z.object({ ... }) inner object literal into a best-effort JSON Schema."""
    props_raw = _extract_object_props(obj_body)
    properties: dict[str, Any] = {}
    required: list[str] = []
    for key, val in props_raw.items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
            continue
        prop: dict[str, Any] = {}
        zmatch = re.match(r"z\.([A-Za-z]+)\s*\(", val)
        if zmatch:
            zkind = zmatch.group(1)
            mapped = _ZOD_TYPE_MAP.get(zkind)
            if mapped:
                prop["type"] = mapped
            elif zkind == "union":
                prop["anyOf"] = []
            elif zkind not in ("any", "unknown"):
                prop["type"] = "string"
        else:
            # Non-zod reference; leave untyped only if clearly dynamic.
            prop["type"] = "string"

        is_optional = ".optional(" in val or ".default(" in val or ".nullish(" in val
        if not is_optional:
            required.append(key)
        properties[key] = prop
    return {"type": "object", "properties": properties, "required": required}


def _parse_input_schema(
    raw: str | None, zod_consts: dict[str, dict[str, Any]]
) -> dict[str, Any] | None:
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None
    # Direct local schema const reference (e.g. EchoSchema or EchoSchema.shape)
    ref_match = re.fullmatch(r"([A-Za-z_$][A-Za-z0-9_$]*)(?:\.shape)?", s)
    if ref_match and ref_match.group(1) in zod_consts:
        return zod_consts[ref_match.group(1)]

    # Wrapper helper like jsonSchema2020(ReadTextFileArgsSchema.shape)
    wrap_match = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*\s*\((.*)\)\s*$", s, re.DOTALL)
    if wrap_match and not s.startswith("z."):
        inner = wrap_match.group(1).strip()
        inner_ref = re.fullmatch(r"([A-Za-z_$][A-Za-z0-9_$]*)(?:\.shape)?", inner)
        if inner_ref and inner_ref.group(1) in zod_consts:
            return zod_consts[inner_ref.group(1)]
        if inner.startswith("{") and "z." in inner:
            return _zod_object_to_json_schema(inner)

    # Inline z.object({ ... })
    if s.startswith("z.object("):
        open_idx = s.find("(")
        close_idx = _find_matching(s, open_idx, "(", ")")
        if close_idx != -1:
            inner = s[open_idx + 1 : close_idx].strip()
            if inner.startswith("{"):
                return _zod_object_to_json_schema(inner)
        return {"type": "object", "properties": {}, "required": []}

    # Bare object literal: either Zod shape `{ a: z.string() }` or JSON Schema `{ type: "object" }`
    if s.startswith("{") and s.endswith("}"):
        props = _extract_object_props(s)
        if props.get("type") and _eval_string_expr(props["type"]) == "object":
            schema: dict[str, Any] = {"type": "object"}
            if "additionalProperties" in props:
                bval = _parse_bool(props["additionalProperties"])
                if bval is not None:
                    schema["additionalProperties"] = bval
            if "properties" in props and props["properties"].startswith("{"):
                js_props: dict[str, Any] = {}
                for p_name, p_val in _extract_object_props(props["properties"]).items():
                    if p_val.startswith("{"):
                        sub = _extract_object_props(p_val)
                        p_obj: dict[str, Any] = {}
                        tval = _eval_string_expr(sub.get("type", ""))
                        if tval:
                            p_obj["type"] = tval
                        js_props[p_name] = p_obj
                    else:
                        js_props[p_name] = {}
                schema["properties"] = js_props
            return schema
        if "z." in s:
            return _zod_object_to_json_schema(s)
        if not props:
            return {"type": "object", "properties": {}, "required": []}
    return None


def _collect_local_consts(
    clean: str,
) -> tuple[dict[str, str], dict[str, dict[str, str]], dict[str, dict[str, Any]]]:
    str_consts: dict[str, str] = {}
    for m in _CONST_STR_RE.finditer(clean):
        var_name, quote, inner = m.group(1), m.group(2), m.group(3)
        if quote == "`" and "${" in inner:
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
    for m in _CONST_OBJ_RE.finditer(clean):
        var_name = m.group(1)
        open_idx = m.end() - 1
        close_idx = _find_matching(clean, open_idx, "{", "}")
        if close_idx != -1:
            obj_consts.setdefault(var_name, _extract_object_props(clean[open_idx : close_idx + 1]))

    return str_consts, obj_consts, zod_consts


def _line_of(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def extract_ts_tools(raw: str, rel_path: str) -> list[ToolSpec]:
    """Extract ToolSpec definitions from a TypeScript/JavaScript source string."""
    if not _TOOL_NAME_FILTER_RE.search(raw):
        return []

    clean = _mask_comments(raw.replace("\r\n", "\n"))
    str_consts, obj_consts, zod_consts = _collect_local_consts(clean)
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
            props = _extract_object_props(cfg_raw)
        elif re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", cfg_raw) and cfg_raw in obj_consts:
            props = obj_consts[cfg_raw]
        else:
            props = {}
        title = _eval_string_expr(props.get("title", ""), str_consts)
        desc = _eval_string_expr(props.get("description", ""), str_consts) or ""
        input_schema = _parse_input_schema(props.get("inputSchema"), zod_consts)
        annotations = _parse_annotations(props.get("annotations"))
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
        # Drop trailing handler callback (arrow/function/identifier)
        middle = args[1:-1] if len(args) >= 3 else []
        for idx, arg in enumerate(middle):
            s = arg.strip()
            str_val = _eval_string_expr(s, str_consts)
            if str_val is not None and not desc:
                desc = str_val
                continue
            if s.startswith("{") and input_schema is None and "z." in s:
                input_schema = _zod_object_to_json_schema(s)
                continue
            if s.startswith("z.object(") and input_schema is None:
                input_schema = _parse_input_schema(s, zod_consts)
                continue
            if s.startswith("{") and any(
                k in s
                for k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
            ):
                annotations = _parse_annotations(s)
                continue
            if idx == 0 and input_schema is None and s.startswith("{"):
                input_schema = _parse_input_schema(s, zod_consts)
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

    # 3. server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [...] }))
    for m in _LIST_TOOLS_HANDLER_RE.finditer(clean):
        open_idx = clean.find("(", m.start())
        close_idx = _find_matching(clean, open_idx, "(", ")")
        if close_idx == -1:
            continue
        handler_body = clean[open_idx:close_idx]
        for tmatch in re.finditer(r"\btools\s*:\s*\[", handler_body):
            arr_start = tmatch.end() - 1
            arr_end = _find_matching(handler_body, arr_start, "[", "]")
            if arr_end == -1:
                continue
            items = _split_top_level(handler_body[arr_start + 1 : arr_end], sep=",")
            for item in items:
                s = item.strip()
                if not s.startswith("{"):
                    continue
                props = _extract_object_props(s)
                tool_name = _eval_string_expr(props.get("name", ""), str_consts)
                if not tool_name:
                    continue
                title = _eval_string_expr(props.get("title", ""), str_consts)
                desc = _eval_string_expr(props.get("description", ""), str_consts) or ""
                input_schema = _parse_input_schema(props.get("inputSchema"), zod_consts)
                annotations = _parse_annotations(props.get("annotations"))
                abs_pos = open_idx + tmatch.start()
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
                    )
                )

    return tools


def scan_ts_js_mcp_files(target: Path) -> tuple[list[ToolSpec], list[Finding]]:
    """Scan TypeScript/JavaScript files under target for MCP tools and SSE deprecations."""
    tools: list[ToolSpec] = []
    findings: list[Finding] = []

    for fpath in iter_ts_js_files(target):
        try:
            rel_path = fpath.relative_to(target).as_posix() if target.is_dir() else fpath.name
        except ValueError:
            rel_path = fpath.as_posix()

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
            raw = raw_bytes.decode("utf-8")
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

        sse_match = _DEPRECATED_TS_SSE_RE.search(raw)
        if sse_match:
            sse_line = raw.count("\n", 0, sse_match.start()) + 1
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

        tools.extend(extract_ts_tools(raw, rel_path))

    return tools, findings
