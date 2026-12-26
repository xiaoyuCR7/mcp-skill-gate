"""Zero-dependency TypeScript/JavaScript MCP tool extractor (Layer 0 static scan)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from mcp_skill_gate.config import path_is_ignored
from mcp_skill_gate.models import Finding, Severity, ToolSpec
from mcp_skill_gate.scanners.base import (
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
from mcp_skill_gate.scanners.ts_schema import (
    collect_local_consts,
    eval_string_expr,
    extract_object_props,
    parse_annotations,
    parse_input_schema,
    parse_output_schema,
)

TS_JS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"})
TS_IGNORED_DIRS = IGNORED_DIRS
TS_TEST_DIRS = TEST_FIXTURE_DIRS
MAX_TS_FILE_BYTES = MAX_SOURCE_BYTES

_DEPRECATED_TS_SSE_RE = re.compile(r"\bSSEServerTransport\b")
_REGISTER_TOOL_RE = re.compile(r"\b[A-Za-z_$][A-Za-z0-9_$]*\.registerTool\s*\(")
_TOOL_CALL_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.tool\s*\(")
_LIST_TOOLS_HANDLER_RE = re.compile(r"\bsetRequestHandler\s*\(\s*ListToolsRequestSchema\s*,")
_TOOL_NAME_FILTER_RE = re.compile(r"(?:\.registerTool|\.tool|ListToolsRequestSchema)")
_NON_TOOL_RECEIVERS = frozenset(
    {
        "console",
        "math",
        "json",
        "object",
        "array",
        "string",
        "promise",
        "path",
        "fs",
        "process",
        "zod",
        "z",
        "expect",
        "assert",
        "it",
        "describe",
        "test",
    }
)
_CTX_PARAM = r"(?:_?ctx|_?context|_?extra)(?:\s*:\s*[^)=,]+)?\s*"
_ZERO_ARG_HANDLER_RE = re.compile(
    rf"^(?:async\s+)?(?:"
    rf"\(\s*(?:{_CTX_PARAM})?\)\s*(?::[^=]+)?=>|"
    rf"(?:_?ctx|_?context|_?extra)\s*=>|"
    rf"function(?:\s+[A-Za-z_$][A-Za-z0-9_$]*)?\s*\(\s*(?:{_CTX_PARAM})?\)"
    rf")"
)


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
    return iter_source_files(
        root,
        TS_JS_EXTENSIONS,
        ignored_dirs=TS_IGNORED_DIRS,
        test_dirs=TS_TEST_DIRS,
        case_insensitive=True,
        skip_file=_is_skipped_ts_file,
    )


def _is_zero_arg_handler(raw: str) -> bool:
    return bool(_ZERO_ARG_HANDLER_RE.match(raw.strip()))


def extract_ts_tools(
    raw: str,
    rel_path: str,
    *,
    _clean: str | None = None,
    _code_only: str | None = None,
) -> list[ToolSpec]:
    """Extract ToolSpec definitions from a TypeScript/JavaScript source string."""
    if not _TOOL_NAME_FILTER_RE.search(raw):
        return []

    clean = (
        _clean
        if _clean is not None
        else mask_c_comments(raw.replace("\r\n", "\n"), mode=LexMode.TS)
    )
    code_only = _code_only if _code_only is not None else mask_c_strings(clean, mode=LexMode.TS)
    str_consts, obj_consts, zod_consts, arr_consts, obj_raw_consts = collect_local_consts(clean)
    tools: list[ToolSpec] = []
    seen_keys: set[tuple[str, int]] = set()

    def _append(spec: ToolSpec) -> None:
        key = (spec.name, spec.line or 0)
        if key not in seen_keys:
            seen_keys.add(key)
            tools.append(spec)

    # 1. server.registerTool(name, config, handler)
    for m in _REGISTER_TOOL_RE.finditer(code_only):
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.TS)
        if close_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.TS)
        if len(args) < 2:
            continue
        tool_name = eval_string_expr(args[0], str_consts)
        if not tool_name:
            continue
        cfg_raw = args[1].strip()
        if cfg_raw.startswith("{"):
            props = extract_object_props(cfg_raw, obj_consts=obj_consts)
        elif re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", cfg_raw) and cfg_raw in obj_consts:
            props = obj_consts[cfg_raw]
        else:
            props = {}
        title = eval_string_expr(props.get("title", ""), str_consts)
        desc = eval_string_expr(props.get("description", ""), str_consts) or ""
        input_schema = parse_input_schema(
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
        output_schema = parse_output_schema(
            props.get("outputSchema"),
            zod_consts,
            obj_raw_consts=obj_raw_consts,
            obj_consts=obj_consts,
            str_consts=str_consts,
        )
        annotations = parse_annotations(props.get("annotations"), obj_consts=obj_consts)
        _append(
            ToolSpec(
                name=tool_name.strip(),
                description=desc.strip(),
                input_schema=input_schema,
                path=rel_path,
                line=line_of(clean, m.start()),
                source="typescript",
                annotations=annotations,
                title=title.strip() if title else None,
                output_schema=output_schema,
            )
        )

    # 2. server.tool(name, [desc,] [zodShape,] [annotations,] handler)
    for m in _TOOL_CALL_RE.finditer(code_only):
        if m.group(1).lower() in _NON_TOOL_RECEIVERS:
            continue
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.TS)
        if close_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.TS)
        if len(args) < 2:
            continue
        tool_name = eval_string_expr(args[0], str_consts)
        if not tool_name:
            continue
        desc = ""
        input_schema: dict[str, Any] | None = None
        annotations: dict[str, Any] = {}
        middle = args[1:-1] if len(args) >= 3 else []
        for arg in middle:
            s = arg.strip()
            str_val = eval_string_expr(s, str_consts)
            if str_val is not None and not desc:
                desc = str_val
                continue
            cand_ann = parse_annotations(s, obj_consts=obj_consts)
            if cand_ann and not annotations:
                annotations = cand_ann
                continue
            if input_schema is None:
                parsed_schema = parse_input_schema(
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
                line=line_of(clean, m.start()),
                source="typescript",
                annotations=annotations,
            )
        )

    # 3. server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [...] | TOOLS }))
    for m in _LIST_TOOLS_HANDLER_RE.finditer(code_only):
        open_idx = clean.find("(", m.start())
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.TS)
        if close_idx == -1:
            continue
        handler_body = clean[open_idx:close_idx]
        candidate_groups: list[tuple[int, list[str]]] = []

        for tmatch in re.finditer(r"\btools\s*:\s*\[", handler_body):
            arr_start = tmatch.end() - 1
            arr_end = find_matching(handler_body, arr_start, "[", "]", mode=LexMode.TS)
            if arr_end != -1:
                items = split_top_level(
                    handler_body[arr_start + 1 : arr_end], sep=",", mode=LexMode.TS
                )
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
                    props = extract_object_props(s, obj_consts=obj_consts)
                elif re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", s) and s in obj_consts:
                    props = obj_consts[s]
                else:
                    continue
                tool_name = eval_string_expr(props.get("name", ""), str_consts)
                if not tool_name:
                    continue
                title = eval_string_expr(props.get("title", ""), str_consts)
                desc = eval_string_expr(props.get("description", ""), str_consts) or ""
                input_schema = parse_input_schema(
                    props.get("inputSchema"),
                    zod_consts,
                    obj_raw_consts=obj_raw_consts,
                    obj_consts=obj_consts,
                    str_consts=str_consts,
                )
                output_schema = parse_output_schema(
                    props.get("outputSchema"),
                    zod_consts,
                    obj_raw_consts=obj_raw_consts,
                    obj_consts=obj_consts,
                    str_consts=str_consts,
                )
                annotations = parse_annotations(props.get("annotations"), obj_consts=obj_consts)
                _append(
                    ToolSpec(
                        name=tool_name.strip(),
                        description=desc.strip(),
                        input_schema=input_schema,
                        path=rel_path,
                        line=line_of(clean, abs_pos),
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
        rel_path = display_path(fpath, target)
        if path_is_ignored(rel_path, ignore_paths):
            continue

        raw, read_err = read_text_safe(fpath, max_bytes=MAX_TS_FILE_BYTES)
        if read_err is not None:
            if read_err.startswith("encoding:"):
                findings.append(
                    Finding(
                        rule_id="MCP_ENCODING",
                        severity=Severity.ERROR,
                        category="mcp",
                        message=f"TS/JS file is not valid UTF-8: {read_err[10:]}",
                        path=rel_path,
                    )
                )
            continue
        assert raw is not None

        clean = mask_c_comments(raw.replace("\r\n", "\n"), mode=LexMode.TS)
        code_only = mask_c_strings(clean, mode=LexMode.TS)
        sse_match = _DEPRECATED_TS_SSE_RE.search(code_only)
        if sse_match:
            sse_line = line_of(clean, sse_match.start())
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

        tools.extend(extract_ts_tools(raw, rel_path, _clean=clean, _code_only=code_only))

    return tools, findings


class TsJsMCPScanner:
    """Scanner for TypeScript/JavaScript MCP servers."""

    name = "typescript"

    def scan(
        self,
        target: Path,
        *,
        ignore_paths: list[str] | None = None,
    ) -> ScanResult:
        tools, findings = scan_ts_js_mcp_files(target, ignore_paths=ignore_paths)
        return ScanResult(tools=tools, findings=findings)
