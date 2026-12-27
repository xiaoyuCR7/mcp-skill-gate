"""Zero-dependency Rust MCP tool extractor (rmcp #[tool] macros & manual Tool builders)."""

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

RUST_IGNORED_DIRS = IGNORED_DIRS | frozenset({"target"})

_RUST_MCP_CONTEXT_RE = re.compile(
    r"\b(?:rmcp|tool_router|tool_box|ServerHandler|CallToolResult|McpError|ToolAnnotations|Tool::new)\b"
    r"|\buse\s+[A-Za-z0-9_:]*mcp\b"
)
_RUST_SSE_RE = re.compile(r"\b(?:SseServer::serve|SseServerConfig|transport::sse_server)\b")
_RUST_SSE_DEF_RE = re.compile(r"\b(?:struct|mod)\s+(?:SseServerConfig|sse_server)\b")
_RUST_CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
_RUST_CONST_STR_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?const\s+([A-Z_][A-Z0-9_]*)\s*:\s*(?:&(?:\'static\s+)?str|String)\s*=\s*"
    r'(r(#*)".*?"\3|"[^"\\]*(?:\\.[^"\\]*)*")\s*;',
    re.DOTALL,
)
_RUST_TYPE_ALIAS_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?type\s+([A-Za-z_][A-Za-z0-9_]*)(?:<[^>]*>)?\s*=\s*([^;]+);"
)
_RUST_USE_RE = re.compile(
    r"(?:^|\n)[ \t]*(pub(?:\([^)]*\))?\s+)?use\s+([^;]+);",
    re.DOTALL,
)
_RUST_STRUCT_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)"
    r"(?:<[^>]*>)?\s*\{"
)
_RUST_TOOL_ATTR_RE = re.compile(r"#\s*\[\s*(?:rmcp\s*::\s*)?tool\s*(?:\(|\]\s*)")
_RUST_TOOL_NEW_RE = re.compile(r"\b(?:[A-Za-z0-9_:]+::)?Tool::(new|new_with_raw)\s*\(")
_RUST_TOOL_STRUCT_RE = re.compile(r"\b(?:[A-Za-z0-9_:]+::)?Tool\s*\{")
_RUST_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RUST_ESCAPE_RE = re.compile(
    r"\\(?:(\r?\n[ \t]*)|(u\{[0-9a-fA-F_]+\})|(x[0-9a-fA-F]{2})|([nrt0\\\"']))"
)
_RUST_SIMPLE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "0": "\x00",
    "\\": "\\",
    '"': '"',
    "'": "'",
}
_RUST_INT_TYPES = frozenset(
    {
        "i8",
        "i16",
        "i32",
        "i64",
        "i128",
        "isize",
        "u8",
        "u16",
        "u32",
        "u64",
        "u128",
        "usize",
    }
)
_RUST_STR_TYPES = frozenset({"String", "str", "PathBuf", "Path", "Uuid", "Url", "char"})
_RUST_ARR_WRAPPERS = frozenset({"Vec", "HashSet", "BTreeSet", "SmallVec"})
_RUST_MAP_WRAPPERS = frozenset({"HashMap", "BTreeMap", "Map", "IndexMap"})
_RUST_INJECTED_TYPES = (
    "RequestContext",
    "Peer",
    "Meta",
    "Extension",
    "Parts",
    "ServerRequest",
)
_MAX_PARSE_DEPTH = 32
_RUST_ANN_BUILDER_MAP = {
    "read_only": "readOnlyHint",
    "destructive": "destructiveHint",
    "idempotent": "idempotentHint",
    "open_world": "openWorldHint",
}


@dataclass
class _RustFileInfo:
    fpath: Path
    rel_path: str
    crate_root: Path
    mod_path: tuple[str, ...]
    clean: str
    code_only: str
    raw_structs: dict[str, dict[str, Any]]
    flatten_specs: dict[str, list[tuple[str, bool]]]
    type_aliases: dict[str, str]
    str_consts: dict[str, str]
    imported_symbols: dict[str, tuple[tuple[str, ...], str]] = field(default_factory=dict)
    imported_modules: dict[str, tuple[str, ...]] = field(default_factory=dict)
    glob_modules: list[tuple[str, ...]] = field(default_factory=list)
    pub_reexports: dict[str, tuple[tuple[str, ...], str]] = field(default_factory=dict)
    pub_glob_reexports: list[tuple[str, ...]] = field(default_factory=list)
    has_mcp_or_sse: bool = False


def iter_rust_files(root: Path) -> list[Path]:
    """Safely walk Rust source files without following symlinks."""
    return iter_source_files(
        root,
        ".rs",
        ignored_dirs=RUST_IGNORED_DIRS,
        test_dirs=TEST_FIXTURE_DIRS,
    )


def _strip_cfg_test_blocks(clean: str, code_only: str | None = None) -> str:
    """Replace `#[cfg(test)] mod/fn ... { ... }` bodies with spaces while keeping line numbers."""
    scan = code_only if code_only is not None else clean
    chars = list(clean)
    n = len(scan)
    for m in _RUST_CFG_TEST_RE.finditer(scan):
        pos = m.end()
        while pos < n:
            while pos < n and scan[pos].isspace():
                pos += 1
            if pos < n and scan[pos] == "#":
                bracket = scan.find("[", pos)
                if bracket == -1:
                    break
                b_end = find_matching(clean, bracket, "[", "]", mode=LexMode.RUST)
                if b_end == -1:
                    break
                pos = b_end + 1
                continue
            break
        brace = scan.find("{", pos)
        semi = scan.find(";", pos)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        end = find_matching(clean, brace, "{", "}", mode=LexMode.RUST)
        if end == -1:
            continue
        for i in range(m.start(), end + 1):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def _unescape_rust_string(raw: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            return ""
        if match.group(2):
            digits = match.group(2)[2:-1].replace("_", "")
            if not digits:
                return match.group(0)
            cp = int(digits, 16)
            return (
                chr(cp)
                if (0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF))
                else match.group(0)
            )
        if match.group(3):
            return chr(int(match.group(3)[1:], 16))
        return _RUST_SIMPLE_ESCAPES.get(match.group(4), match.group(0))

    return _RUST_ESCAPE_RE.sub(_repl, raw)


def _eval_rust_str(
    expr: str, str_consts: dict[str, str] | None = None, *, _depth: int = 0
) -> str | None:
    if _depth >= _MAX_PARSE_DEPTH:
        return None
    s = expr.strip()
    if not s:
        return None
    if s.startswith("concat!(") and s.endswith(")"):
        parts = split_top_level(s[8:-1], sep=",", mode=LexMode.RUST)
        out: list[str] = []
        for part in parts:
            val = _eval_rust_str(part, str_consts, _depth=_depth + 1)
            if val is None:
                return None
            out.append(val)
        return "".join(out)
    for suffix in (".into()", ".to_string()", ".to_owned()", ".as_str()"):
        if s.endswith(suffix):
            return _eval_rust_str(s[: -len(suffix)], str_consts, _depth=_depth + 1)
    if s.startswith("Some(") and s.endswith(")"):
        return _eval_rust_str(s[5:-1], str_consts, _depth=_depth + 1)
    if s.startswith("Cow::Borrowed(") and s.endswith(")"):
        return _eval_rust_str(s[14:-1], str_consts, _depth=_depth + 1)
    if str_consts and _RUST_IDENT_RE.fullmatch(s):
        return str_consts.get(s)
    m_raw = re.fullmatch(r'r(#*)"(.*)"\1', s, re.DOTALL)
    if m_raw:
        return m_raw.group(2)
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return _unescape_rust_string(s[1:-1])
    return None


def _eval_rust_bool(expr: str) -> bool | None:
    s = expr.strip()
    if s.startswith("Some(") and s.endswith(")"):
        s = s[5:-1].strip()
    if s == "true":
        return True
    if s == "false":
        return False
    return None


def _rename_field(name: str, strategy: str | None) -> str:
    if not strategy:
        return name
    parts = [p for p in name.split("_") if p]
    if not parts:
        return name
    if strategy == "camelCase":
        return parts[0] + "".join(p.capitalize() for p in parts[1:])
    if strategy == "PascalCase":
        return "".join(p.capitalize() for p in parts)
    if strategy == "kebab-case":
        return "-".join(parts)
    if strategy == "snake_case":
        return "_".join(p.lower() for p in parts)
    return name


def _map_rust_type(rust_type: str, *, _depth: int = 0) -> tuple[str | None, bool]:
    """Return (json_schema_type, is_optional)."""
    if _depth >= _MAX_PARSE_DEPTH:
        return None, False
    t = rust_type.strip()
    is_opt = False
    while t.startswith("&"):
        t = t[1:].strip()
        if t.startswith("'"):
            sp = t.find(" ")
            t = t[sp + 1 :].strip() if sp != -1 else ""
        if t.startswith("mut "):
            t = t[4:].strip()
    m_opt = re.fullmatch(r"(?:[A-Za-z0-9_:]+::)?Option\s*<(.+)>$", t, re.DOTALL)
    if m_opt:
        is_opt = True
        inner, _ = _map_rust_type(m_opt.group(1), _depth=_depth + 1)
        return inner, True
    m_box = re.fullmatch(r"(?:Box|Arc|Cow)\s*<(.+)>$", t, re.DOTALL)
    if m_box:
        inner, sub_opt = _map_rust_type(m_box.group(1).split(",")[-1], _depth=_depth + 1)
        return inner, is_opt or sub_opt
    if t.startswith("[") and t.endswith("]"):
        return "array", is_opt
    outer = t.split("<", 1)[0].strip().rsplit("::", 1)[-1]
    if outer in _RUST_STR_TYPES:
        return "string", is_opt
    if outer in _RUST_INT_TYPES:
        return "integer", is_opt
    if outer in ("f32", "f64"):
        return "number", is_opt
    if outer == "bool":
        return "boolean", is_opt
    if outer in _RUST_ARR_WRAPPERS:
        return "array", is_opt
    if outer in _RUST_MAP_WRAPPERS or outer == "JsonObject":
        return "object", is_opt
    if outer == "Value":
        return None, is_opt
    return "object", is_opt


def _extract_leading_doc_comments(raw_lines: list[str], target_line_1based: int) -> str:
    """Collect contiguous `///` doc comments directly above target_line_1based."""
    docs: list[str] = []
    idx = target_line_1based - 2
    while idx >= 0:
        stripped = raw_lines[idx].strip()
        if stripped.startswith("///"):
            docs.append(stripped[3:].strip())
            idx -= 1
            continue
        if stripped.startswith("#["):
            idx -= 1
            continue
        break
    docs.reverse()
    return " ".join(d for d in docs if d).strip()


def _extract_doc_attrs_between(raw_slice: str) -> str:
    docs: list[str] = []
    for line in raw_slice.splitlines():
        s = line.strip()
        if s.startswith("///"):
            docs.append(s[3:].strip())
            continue
        doc_m = re.search(r'#\s*\[\s*doc\s*=\s*"([^"]*)"\s*\]', s)
        if doc_m:
            docs.append(doc_m.group(1).strip())
    return " ".join(d for d in docs if d).strip()


def _collect_rust_structs(
    clean: str, code_only: str, raw_lines: list[str]
) -> dict[str, dict[str, Any]]:
    structs, _flatten = _collect_rust_structs_ext(clean, code_only, raw_lines)
    return structs


def _collect_rust_structs_ext(
    clean: str, code_only: str, raw_lines: list[str]
) -> tuple[dict[str, dict[str, Any]], dict[str, list[tuple[str, bool]]]]:
    structs: dict[str, dict[str, Any]] = {}
    flatten_specs: dict[str, list[tuple[str, bool]]] = {}
    for m in _RUST_STRUCT_RE.finditer(code_only):
        name = m.group(1)
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "{", "}", mode=LexMode.RUST)
        if close_idx == -1:
            continue
        # Only inspect contiguous attributes/comments directly above `struct`.
        struct_line = line_of(clean, m.start())
        header_lines: list[str] = []
        h_idx = struct_line - 2
        while h_idx >= 0:
            hs = raw_lines[h_idx].strip()
            if not hs:
                h_idx -= 1
                continue
            if hs.startswith(("#[", "///", "//")):
                header_lines.append(hs)
                h_idx -= 1
                continue
            break
        header_lines.reverse()
        header_text = "\n".join(header_lines)
        rename_m = re.search(r'rename_all\s*=\s*"([A-Za-z_-]+)"', header_text)
        rename_all = rename_m.group(1) if rename_m else None

        body_start_line = line_of(clean, open_idx)
        body_end_line = line_of(clean, close_idx)
        body_raw = "\n".join(raw_lines[body_start_line - 1 : body_end_line])
        brace_in_raw = body_raw.find("{")
        if brace_in_raw == -1:
            continue
        inner_raw = body_raw[brace_in_raw + 1 :]
        if "}" in inner_raw:
            inner_raw = inner_raw[: inner_raw.rfind("}")]

        properties: dict[str, dict[str, Any]] = {}
        required: list[str] = []
        cur_flatten: list[tuple[str, bool]] = []
        # Split top-level struct fields respecting <...>, (...), [...], {...}, and strings.
        entries: list[str] = []
        cur_start = 0
        dp = db = dk = da = 0
        i = 0
        n_inner = len(inner_raw)
        while i < n_inner:
            ch = inner_raw[i]
            if ch == "/" and i + 1 < n_inner and inner_raw[i + 1] == "/":
                nl = inner_raw.find("\n", i)
                if nl == -1:
                    break
                i = nl + 1
                continue
            if ch == '"':
                i += 1
                while i < n_inner:
                    if inner_raw[i] == "\\" and i + 1 < n_inner:
                        i += 2
                        continue
                    i += 1
                    if inner_raw[i - 1] == '"':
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
            elif ch == "<":
                da += 1
            elif ch == ">":
                da = max(0, da - 1)
            elif ch == "," and dp == 0 and db == 0 and dk == 0 and da == 0:
                entries.append(inner_raw[cur_start:i])
                cur_start = i + 1
            i += 1
        if cur_start < n_inner:
            entries.append(inner_raw[cur_start:])

        for entry in entries:
            pending_attrs: list[str] = []
            pending_docs: list[str] = []
            decl_lines: list[str] = []
            for line in entry.splitlines():
                s = line.strip()
                if not s:
                    continue
                if s.startswith("///"):
                    pending_docs.append(s[3:].strip())
                    continue
                if s.startswith("//"):
                    continue
                if s.startswith("#["):
                    pending_attrs.append(s)
                    continue
                decl_lines.append(s)
            decl = " ".join(decl_lines).strip()
            if not decl:
                continue
            # Also handle trailing inline attribute placed before field on same line.
            while decl.startswith("#["):
                b_close = find_matching(decl, 1, "[", "]", mode=LexMode.RUST)
                if b_close == -1:
                    break
                pending_attrs.append(decl[: b_close + 1])
                decl = decl[b_close + 1 :].strip()
            fm = re.match(
                r"^(?:pub(?:\([^)]*\))?\s+)?(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$",
                decl,
                re.DOTALL,
            )
            if not fm:
                continue
            fname, ftype = fm.group(1), fm.group(2).strip().rstrip(",").strip()
            attr_blob = " ".join(pending_attrs)
            if re.search(r"\bskip\b|\bskip_deserializing\b", attr_blob):
                continue
            jtype, is_opt = _map_rust_type(ftype)
            has_default = bool(re.search(r"\bdefault\b", attr_blob))
            if re.search(r"\bflatten\b", attr_blob):
                inner_flat = ftype.strip()
                m_opt_flat = re.fullmatch(
                    r"(?:[A-Za-z0-9_:]+::)?Option\s*<(.+)>$", inner_flat, re.DOTALL
                )
                if m_opt_flat:
                    inner_flat = m_opt_flat.group(1).strip()
                cur_flatten.append((inner_flat, is_opt or has_default))
                continue
            ren_m = re.search(r'rename\s*=\s*"([^"]+)"', attr_blob)
            prop_name = ren_m.group(1) if ren_m else _rename_field(fname, rename_all)
            desc = " ".join(d for d in pending_docs if d).strip()
            sch_desc = re.search(r'schemars\s*\(\s*description\s*=\s*"([^"]+)"', attr_blob)
            doc_attr = re.search(r'doc\s*=\s*"([^"]+)"', attr_blob)
            if sch_desc:
                desc = sch_desc.group(1)
            elif doc_attr and not desc:
                desc = doc_attr.group(1).strip()

            prop: dict[str, Any] = {}
            if jtype is not None:
                prop["type"] = jtype
            if desc:
                prop["description"] = desc
            properties[prop_name] = prop
            if not is_opt and not has_default:
                required.append(prop_name)

        structs[name] = {
            "type": "object",
            "properties": properties,
            "required": required,
        }
        if cur_flatten:
            flatten_specs[name] = cur_flatten
    return structs, flatten_specs


def _strip_json_trailing_commas(text: str) -> str:
    """Remove trailing commas before `}` or `]` outside double-quoted JSON strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < n and text[j] in ("}", "]"):
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _schema_from_rust_type_expr(
    type_name: str,
    structs: dict[str, dict[str, Any]],
    *,
    resolve_struct: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any] | None:
    cleaned = type_name.strip()
    if not cleaned:
        return None
    if resolve_struct is not None:
        resolved = resolve_struct(cleaned)
        if resolved is not None:
            return json.loads(json.dumps(resolved))
    short = cleaned.split("<", 1)[0].strip().rsplit("::", 1)[-1]
    if short in structs:
        return json.loads(json.dumps(structs[short]))
    jtype, _ = _map_rust_type(cleaned)
    if jtype is not None:
        return {"type": jtype}
    return None


def _parse_json_macro(
    expr: str,
    structs: dict[str, dict[str, Any]] | None = None,
    *,
    resolve_struct: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any] | None:
    """Safely parse `serde_json::json!({ ... })` / `json!{ ... }` or schema helper calls."""
    if structs is not None or resolve_struct is not None:
        m_helper = re.search(
            r"\b(?:cached_schema_for_type|schema_for_type)\s*::\s*<(.+)>\s*\(\s*\)",
            expr,
            re.DOTALL,
        )
        if m_helper:
            return _schema_from_rust_type_expr(
                m_helper.group(1), structs or {}, resolve_struct=resolve_struct
            )
        m_mac = re.search(r"\bschema_for!\s*\(\s*([^)]+)\s*\)", expr)
        if m_mac:
            return _schema_from_rust_type_expr(
                m_mac.group(1), structs or {}, resolve_struct=resolve_struct
            )
    m = re.search(r"\bjson!\s*([({])", expr)
    if not m:
        return None
    delim = m.group(1)
    open_idx = m.end() - 1
    if delim == "(":
        close_idx = find_matching(expr, open_idx, "(", ")", mode=LexMode.RUST)
        if close_idx == -1:
            return None
        inner = expr[open_idx + 1 : close_idx].strip()
    else:
        close_idx = find_matching(expr, open_idx, "{", "}", mode=LexMode.RUST)
        if close_idx == -1:
            return None
        inner = expr[open_idx : close_idx + 1].strip()
    if not inner.startswith("{"):
        return None
    cleaned = _strip_json_trailing_commas(inner)
    try:
        parsed = json.loads(
            cleaned,
            parse_constant=lambda tok: (_ for _ in ()).throw(
                ValueError(f"Non-standard JSON constant: {tok}")
            ),
        )
        return parsed if isinstance(parsed, dict) else None
    except (json.JSONDecodeError, ValueError):
        return None


def _parse_rust_attr_args(
    attr_body: str, str_consts: dict[str, str]
) -> tuple[dict[str, str], dict[str, Any]]:
    kv: dict[str, str] = {}
    annotations: dict[str, Any] = {}
    for item in split_top_level(attr_body, sep=",", mode=LexMode.RUST):
        s = item.strip()
        if not s:
            continue
        if s.startswith("annotations(") and s.endswith(")"):
            ann_inner = s[len("annotations(") : -1]
            for a_item in split_top_level(ann_inner, sep=",", mode=LexMode.RUST):
                if "=" not in a_item:
                    continue
                ak, av = (p.strip() for p in a_item.split("=", 1))
                alias = ANNOTATION_HINT_ALIASES.get(ak)
                if alias:
                    bval = _eval_rust_bool(av)
                    if bval is not None:
                        annotations[alias] = bval
            continue
        if "=" in s:
            k, v = (p.strip() for p in s.split("=", 1))
            kv[k] = v
    return kv, annotations


def _parse_rust_annotations_expr(expr: str) -> dict[str, Any]:
    s = expr.strip()
    if not s:
        return {}
    out: dict[str, Any] = {}
    for m in re.finditer(
        r"\.(read_only|destructive|idempotent|open_world)\s*\(\s*(true|false)\s*\)",
        s,
    ):
        out[_RUST_ANN_BUILDER_MAP[m.group(1)]] = m.group(2) == "true"
    if "{" in s:
        brace = s.find("{")
        close = find_matching(s, brace, "{", "}", mode=LexMode.RUST)
        if close != -1:
            for item in split_top_level(s[brace + 1 : close], sep=",", mode=LexMode.RUST):
                if ":" not in item:
                    continue
                k, v = (p.strip() for p in item.split(":", 1))
                alias = ANNOTATION_HINT_ALIASES.get(k)
                if alias:
                    bval = _eval_rust_bool(v)
                    if bval is not None:
                        out[alias] = bval
    return out


def _strip_rust_param_attrs(p: str) -> str:
    out: list[str] = []
    i = 0
    n = len(p)
    while i < n:
        if p[i] == "#":
            j = i + 1
            while j < n and p[j].isspace():
                j += 1
            if j < n and p[j] == "[":
                b_close = find_matching(p, j, "[", "]", mode=LexMode.RUST)
                if b_close != -1:
                    i = b_close + 1
                    continue
        out.append(p[i])
        i += 1
    return "".join(out).strip()


def _split_rust_param(p_clean: str) -> tuple[str, str] | None:
    """Split a Rust function parameter on the top-level single ':' (ignoring '::')."""
    dp = db = dk = da = 0
    i = 0
    n = len(p_clean)
    while i < n:
        ch = p_clean[i]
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
        elif ch == "<":
            da += 1
        elif ch == ">":
            da = max(0, da - 1)
        elif ch == ":" and dp == 0 and db == 0 and dk == 0 and da == 0:
            if i + 1 < n and p_clean[i + 1] == ":":
                i += 2
                continue
            return p_clean[:i].strip(), p_clean[i + 1 :].strip()
        i += 1
    return None


def _infer_rust_fn_schemas(
    params_text: str,
    ret_text: str,
    structs: dict[str, dict[str, Any]],
    *,
    resolve_struct: Callable[[str], dict[str, Any] | None] | None = None,
) -> tuple[dict[str, Any], Any]:
    def _lookup_struct(type_expr: str) -> dict[str, Any] | None:
        if resolve_struct is not None:
            resolved = resolve_struct(type_expr)
            if resolved is not None:
                return json.loads(json.dumps(resolved))
        short = type_expr.split("<", 1)[0].strip().rsplit("::", 1)[-1]
        if short in structs:
            return json.loads(json.dumps(structs[short]))
        return None

    params = split_top_level(params_text, sep=",", mode=LexMode.RUST)
    tool_params: list[tuple[str, str, str | None]] = []
    for raw_p in params:
        p = raw_p.strip()
        if not p:
            continue
        if re.fullmatch(r"&?\s*(?:mut\s+)?self", p):
            continue
        desc_m = re.search(r'schemars\s*\(\s*description\s*=\s*"([^"]+)"', p)
        p_desc = desc_m.group(1) if desc_m else None
        p_clean = _strip_rust_param_attrs(p)
        split_res = _split_rust_param(p_clean)
        if split_res is None:
            continue
        p_name, p_type = split_res
        if any(tok in p_type for tok in _RUST_INJECTED_TYPES):
            continue
        tool_params.append((p_name, p_type, p_desc))

    input_schema: dict[str, Any]
    if not tool_params:
        input_schema = {"type": "object", "properties": {}, "additionalProperties": False}
    elif len(tool_params) == 1 and re.search(r"\bParameters\s*<", tool_params[0][1]):
        inner_m = re.search(r"\bParameters\s*<(.+)>\s*$", tool_params[0][1], re.DOTALL)
        inner_t = inner_m.group(1).strip() if inner_m else ""
        short = inner_t.split("<", 1)[0].strip().rsplit("::", 1)[-1]
        if short in ("JsonObject", "Map", "HashMap", "BTreeMap"):
            input_schema = {"type": "object"}
        else:
            found = _lookup_struct(inner_t)
            input_schema = (
                found if found is not None else {"type": "object", "properties": {}, "required": []}
            )
    elif len(tool_params) == 1 and _lookup_struct(tool_params[0][1].strip()) is not None:
        found = _lookup_struct(tool_params[0][1].strip())
        assert found is not None
        input_schema = found
    else:
        props: dict[str, Any] = {}
        req: list[str] = []
        for pname, ptype, pdesc in tool_params:
            jtype, is_opt = _map_rust_type(ptype)
            prop: dict[str, Any] = {}
            if jtype is not None:
                prop["type"] = jtype
            if pdesc:
                prop["description"] = pdesc
            clean_name = pname.split()[-1].removeprefix("r#")
            props[clean_name] = prop
            if not is_opt:
                req.append(clean_name)
        input_schema = {"type": "object", "properties": props, "required": req}

    output_schema: Any = None
    json_ret_m = re.search(r"\bJson\s*<", ret_text)
    if json_ret_m:
        a_open = json_ret_m.end() - 1
        a_close = find_matching(ret_text, a_open, "<", ">", mode=LexMode.RUST)
        ret_inner = ret_text[a_open + 1 : a_close].strip() if a_close != -1 else ""
        found_out = _lookup_struct(ret_inner) if ret_inner else None
        if found_out is not None:
            output_schema = found_out
        elif ret_inner:
            output_schema = {"type": "object"}
    return input_schema, output_schema


def _skip_rust_attrs_to_fn(clean: str, start: int) -> tuple[str, int] | None:
    """Advance past trailing #[...] attributes to match `fn <name>` (returning None for impl)."""
    pos = start
    n = len(clean)
    while pos < n:
        while pos < n and clean[pos].isspace():
            pos += 1
        if pos < n and clean[pos] == "#":
            b_open = clean.find("[", pos)
            if b_open == -1:
                return None
            b_close = find_matching(clean, b_open, "[", "]", mode=LexMode.RUST)
            if b_close == -1:
                return None
            pos = b_close + 1
            continue
        break
    if re.match(r"impl\b", clean[pos:]):
        return None
    fn_m = re.match(
        r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*",
        clean[pos:],
    )
    if fn_m is None:
        return None
    fn_name = fn_m.group(1)
    cursor = pos + fn_m.end()
    if cursor < n and clean[cursor] == "<":
        g_close = find_matching(clean, cursor, "<", ">", mode=LexMode.RUST)
        if g_close == -1:
            return None
        cursor = g_close + 1
        while cursor < n and clean[cursor].isspace():
            cursor += 1
    if cursor >= n or clean[cursor] != "(":
        return None
    return fn_name, cursor


def _collect_rust_type_aliases(code_only: str) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for m in _RUST_TYPE_ALIAS_RE.finditer(code_only):
        alias_name, target = m.group(1), m.group(2).strip()
        if alias_name and target and target != alias_name:
            aliases.setdefault(alias_name, target)
    return aliases


def _collect_rust_str_consts(clean: str) -> dict[str, str]:
    str_consts: dict[str, str] = {}
    for m in _RUST_CONST_STR_RE.finditer(clean):
        val = _eval_rust_str(m.group(2))
        if val is not None:
            str_consts.setdefault(m.group(1), val)
    return str_consts


def _strip_rust_type_path(type_expr: str, *, _depth: int = 0) -> str:
    if _depth >= _MAX_PARSE_DEPTH:
        return type_expr.strip()
    t = type_expr.strip()
    while t.startswith("&"):
        t = t[1:].strip()
        if t.startswith("'"):
            sp = t.find(" ")
            t = t[sp + 1 :].strip() if sp != -1 else ""
        if t.startswith("mut "):
            t = t[4:].strip()
    m_wrap = re.fullmatch(
        r"(?:[A-Za-z0-9_:]+::)?(?:Option|Box|Arc|Cow)\s*<(.+)>$",
        t,
        re.DOTALL,
    )
    if m_wrap:
        inner = m_wrap.group(1).strip()
        if "," in inner:
            inner = inner.rsplit(",", 1)[-1].strip()
        return _strip_rust_type_path(inner, _depth=_depth + 1)
    return t.split("<", 1)[0].strip()


def _resolve_rust_mod_prefix(raw_segs: list[str], current_mod: tuple[str, ...]) -> tuple[str, ...]:
    if not raw_segs:
        return current_mod
    first = raw_segs[0]
    if first == "crate":
        return ("crate", *raw_segs[1:])
    if first == "self":
        return (*current_mod, *raw_segs[1:])
    if first == "super":
        base = list(current_mod)
        i = 0
        while i < len(raw_segs) and raw_segs[i] == "super":
            if len(base) > 1:
                base.pop()
            i += 1
        return (*base, *raw_segs[i:])
    return tuple(raw_segs)


def _expand_rust_use_tree(
    prefix: tuple[str, ...],
    tree: str,
    symbols: dict[str, tuple[tuple[str, ...], str]],
    modules: dict[str, tuple[str, ...]],
    globs: list[tuple[str, ...]],
) -> None:
    s = tree.strip()
    if not s:
        return
    if "{" in s:
        brace = s.find("{")
        close = find_matching(s, brace, "{", "}", mode=LexMode.RUST)
        if close == -1:
            return
        head = s[:brace].strip().rstrip(":").strip()
        head_segs = [seg.strip() for seg in head.split("::") if seg.strip()] if head else []
        sub_prefix = (*prefix, *head_segs)
        inner = s[brace + 1 : close]
        for part in split_top_level(inner, sep=",", mode=LexMode.RUST):
            _expand_rust_use_tree(sub_prefix, part, symbols, modules, globs)
        return
    alias: str | None = None
    if " as " in s:
        left, right = s.rsplit(" as ", 1)
        s = left.strip()
        alias = right.strip()
    segs = [seg.strip() for seg in s.split("::") if seg.strip()]
    if not segs:
        return
    if segs[-1] == "*":
        target_mod = (*prefix, *segs[:-1])
        if target_mod and target_mod[0] == "crate":
            globs.append(target_mod)
        return
    if segs[-1] == "self":
        target_mod = (*prefix, *segs[:-1])
        if target_mod and target_mod[0] == "crate":
            name = alias or target_mod[-1]
            if name and name != "_":
                modules[name] = target_mod
        return
    full = (*prefix, *segs)
    if not full or full[0] != "crate":
        return
    mod_part = full[:-1]
    sym_name = full[-1]
    bind_name = alias or sym_name
    if bind_name and bind_name != "_":
        symbols[bind_name] = (mod_part, sym_name)
        modules[bind_name] = full


def _parse_rust_use_statements(
    code_only: str, current_mod: tuple[str, ...]
) -> tuple[
    dict[str, tuple[tuple[str, ...], str]],
    dict[str, tuple[str, ...]],
    list[tuple[str, ...]],
    dict[str, tuple[tuple[str, ...], str]],
    list[tuple[str, ...]],
]:
    imported_symbols: dict[str, tuple[tuple[str, ...], str]] = {}
    imported_modules: dict[str, tuple[str, ...]] = {}
    glob_modules: list[tuple[str, ...]] = []
    pub_reexports: dict[str, tuple[tuple[str, ...], str]] = {}
    pub_glob_reexports: list[tuple[str, ...]] = []

    for m in _RUST_USE_RE.finditer(code_only):
        is_pub = bool(m.group(1))
        body = m.group(2).strip()
        if not body:
            continue
        first_part = body.split("{", 1)[0].split("::", 1)[0].strip()
        if first_part not in ("crate", "super", "self"):
            # Could be a bare sibling module re-export inside mod.rs (`pub use extra::Foo;`).
            prefix = current_mod
        else:
            segs = [seg.strip() for seg in body.split("::") if seg.strip()]
            prefix_segs: list[str] = []
            while segs and segs[0] in ("crate", "super", "self"):
                prefix_segs.append(segs.pop(0))
            prefix = _resolve_rust_mod_prefix(prefix_segs, current_mod)
            body = "::".join(segs)
            if not body:
                continue
        cur_syms: dict[str, tuple[tuple[str, ...], str]] = {}
        cur_mods: dict[str, tuple[str, ...]] = {}
        cur_globs: list[tuple[str, ...]] = []
        _expand_rust_use_tree(prefix, body, cur_syms, cur_mods, cur_globs)
        imported_symbols.update(cur_syms)
        imported_modules.update(cur_mods)
        glob_modules.extend(cur_globs)
        if is_pub:
            pub_reexports.update(cur_syms)
            pub_glob_reexports.extend(cur_globs)
    return imported_symbols, imported_modules, glob_modules, pub_reexports, pub_glob_reexports


def _find_rust_crate_root(fpath: Path, scan_root: Path) -> Path:
    if scan_root.is_file():
        return fpath.parent
    stop = scan_root.resolve()
    cur = fpath.parent.resolve()
    while True:
        if (cur / "Cargo.toml").is_file():
            return cur
        if cur == stop or cur.parent == cur:
            break
        cur = cur.parent
    return stop


def _rust_module_path(fpath: Path, crate_root: Path) -> tuple[str, ...]:
    try:
        rel = fpath.resolve().relative_to(crate_root.resolve())
    except ValueError:
        return ("crate", fpath.stem)
    parts = list(rel.parts)
    if parts and parts[0] == "src":
        parts = parts[1:]
    if not parts:
        return ("crate",)
    stem = Path(parts[-1]).stem
    dirs = parts[:-1]
    if not dirs and stem in ("lib", "main"):
        return ("crate",)
    if stem == "mod":
        return ("crate", *dirs)
    return ("crate", *dirs, stem)


def _merge_flattened_rust_schema(
    base_schema: dict[str, Any],
    flattens: list[tuple[str, bool]],
    resolve_fn: Callable[[str, frozenset[tuple[tuple[str, ...], str]], int], dict[str, Any] | None],
    visited: frozenset[tuple[tuple[str, ...], str]],
    depth: int,
) -> dict[str, Any]:
    if not flattens or depth >= _MAX_PARSE_DEPTH:
        return json.loads(json.dumps(base_schema))
    props: dict[str, Any] = {}
    req: list[str] = []
    for flat_type, is_opt in flattens:
        sub = resolve_fn(flat_type, visited, depth + 1)
        if isinstance(sub, dict):
            sub_props = sub.get("properties")
            if isinstance(sub_props, dict):
                for pk, pv in sub_props.items():
                    props.setdefault(pk, pv)
            if not is_opt:
                for rk in sub.get("required") or []:
                    if rk not in req:
                        req.append(rk)
    own_props = base_schema.get("properties") or {}
    props.update(json.loads(json.dumps(own_props)))
    for rk in base_schema.get("required") or []:
        if rk not in req:
            req.append(rk)
    return {"type": "object", "properties": props, "required": req}


def _resolve_single_file_rust_structs(
    raw_structs: dict[str, dict[str, Any]],
    flatten_specs: dict[str, list[tuple[str, bool]]],
    type_aliases: dict[str, str],
) -> dict[str, dict[str, Any]]:
    def _resolve_local(
        type_expr: str, visited: frozenset[str], depth: int
    ) -> dict[str, Any] | None:
        if depth >= _MAX_PARSE_DEPTH:
            return None
        short = _strip_rust_type_path(type_expr).rsplit("::", 1)[-1]
        if not short or short in visited:
            return None
        next_vis = visited | {short}
        if short in raw_structs:
            return _merge_flattened_rust_schema(
                raw_structs[short],
                flatten_specs.get(short, []),
                lambda ft, _v, d: _resolve_local(ft, next_vis, d),
                frozenset(),
                depth,
            )
        alias_target = type_aliases.get(short)
        if alias_target:
            return _resolve_local(alias_target, next_vis, depth + 1)
        return None

    out: dict[str, dict[str, Any]] = {}
    for sname in raw_structs:
        resolved = _resolve_local(sname, frozenset(), 0)
        if resolved is not None:
            out[sname] = resolved
    for aname, target in type_aliases.items():
        resolved = _resolve_local(target, frozenset({aname}), 0)
        if resolved is not None:
            out.setdefault(aname, resolved)
    return out


def extract_rust_tools(
    raw: str,
    rel_path: str,
    *,
    _clean: str | None = None,
    _code_only: str | None = None,
    _resolve_struct: Callable[[str], dict[str, Any] | None] | None = None,
    _extra_consts: dict[str, str] | None = None,
) -> list[ToolSpec]:
    """Extract ToolSpec definitions from a Rust MCP server source string."""
    normalized = raw.replace("\r\n", "\n")
    raw_lines = normalized.splitlines()
    clean = _clean if _clean is not None else mask_c_comments(normalized, mode=LexMode.RUST)
    code_only = _code_only if _code_only is not None else mask_c_strings(clean, mode=LexMode.RUST)
    if not _RUST_MCP_CONTEXT_RE.search(code_only):
        return []
    clean = _strip_cfg_test_blocks(clean, code_only=code_only)
    code_only = _strip_cfg_test_blocks(code_only, code_only=code_only)

    str_consts: dict[str, str] = dict(_extra_consts) if _extra_consts else {}
    str_consts.update(_collect_rust_str_consts(clean))
    raw_structs, flatten_specs = _collect_rust_structs_ext(clean, code_only, raw_lines)
    type_aliases = _collect_rust_type_aliases(code_only)
    structs = _resolve_single_file_rust_structs(raw_structs, flatten_specs, type_aliases)

    tools: list[ToolSpec] = []
    seen: set[tuple[str, int]] = set()

    def _append(spec: ToolSpec) -> None:
        key = (spec.name, spec.line or 0)
        if key not in seen:
            seen.add(key)
            tools.append(spec)

    # 1. rmcp #[tool(...)] and bare #[tool] attribute macros on functions
    for m in _RUST_TOOL_ATTR_RE.finditer(code_only):
        matched_text = m.group(0)
        if "(" in matched_text:
            open_idx = m.end() - 1
            close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.RUST)
            if close_idx == -1:
                continue
            bracket_close = clean.find("]", close_idx)
            if bracket_close == -1:
                continue
            attr_body = clean[open_idx + 1 : close_idx].strip()
        else:
            bracket_close = clean.find("]", m.start())
            if bracket_close == -1:
                continue
            attr_body = ""
        if attr_body in ("tool_box", "tool_router"):
            continue
        fn_hit = _skip_rust_attrs_to_fn(code_only, bracket_close + 1)
        if not fn_hit:
            continue
        fn_name, p_open = fn_hit
        p_close = find_matching(clean, p_open, "(", ")", mode=LexMode.RUST)
        params_text = clean[p_open + 1 : p_close] if p_close != -1 else ""
        ret_text = ""
        if p_close != -1:
            body_brace = code_only.find("{", p_close + 1)
            ret_text = clean[p_close + 1 : body_brace] if body_brace != -1 else ""

        kv, annotations = _parse_rust_attr_args(attr_body, str_consts)
        tool_name = _eval_rust_str(kv.get("name", ""), str_consts) or fn_name
        title = _eval_rust_str(kv.get("title", ""), str_consts)
        desc = _eval_rust_str(kv.get("description", ""), str_consts) or ""
        if not desc:
            attr_line = line_of(clean, m.start())
            desc = _extract_leading_doc_comments(raw_lines, attr_line)
        if not desc:
            between_start = line_of(clean, bracket_close + 1)
            fn_line = line_of(clean, p_open)
            between_raw = "\n".join(raw_lines[between_start - 1 : fn_line])
            desc = _extract_doc_attrs_between(between_raw)

        input_schema: dict[str, Any] | None = None
        output_schema: Any = None
        if "input_schema" in kv:
            input_schema = _parse_json_macro(
                kv["input_schema"], structs, resolve_struct=_resolve_struct
            )
        if "output_schema" in kv:
            output_schema = _parse_json_macro(
                kv["output_schema"], structs, resolve_struct=_resolve_struct
            )
        inf_in, inf_out = _infer_rust_fn_schemas(
            params_text, ret_text, structs, resolve_struct=_resolve_struct
        )
        if input_schema is None:
            input_schema = inf_in
        if output_schema is None:
            output_schema = inf_out

        _append(
            ToolSpec(
                name=tool_name.strip(),
                description=desc.strip(),
                input_schema=input_schema,
                path=rel_path,
                line=line_of(clean, m.start()),
                source="rust",
                annotations=annotations,
                title=title.strip() if title else None,
                output_schema=output_schema,
            )
        )

    # 2. Manual Tool::new(...) / Tool::new_with_raw(...) + chained builders
    for m in _RUST_TOOL_NEW_RE.finditer(code_only):
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "(", ")", mode=LexMode.RUST)
        if close_idx == -1:
            continue
        args = split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.RUST)
        if len(args) < 3:
            continue
        tool_name = _eval_rust_str(args[0], str_consts)
        if not tool_name:
            continue
        desc = _eval_rust_str(args[1], str_consts) or ""
        input_schema = _parse_json_macro(args[2], structs, resolve_struct=_resolve_struct)
        title: str | None = None
        annotations: dict[str, Any] = {}
        output_schema: Any = None

        # Scan chained `.with_*(...)` / `.annotate(...)` calls after Tool::new(...)
        tail_pos = close_idx + 1
        while tail_pos < len(code_only):
            ws_pos = tail_pos
            while ws_pos < len(code_only) and code_only[ws_pos].isspace():
                ws_pos += 1
            cm = re.match(
                r"\.(with_title|with_annotations|annotate|with_input_schema|"
                r"with_output_schema|with_raw_output_schema|with_icons|with_meta)\s*",
                code_only[ws_pos:],
            )
            if not cm:
                break
            meth = cm.group(1)
            cursor = ws_pos + cm.end()
            turbo_type: str | None = None
            if cursor + 2 <= len(code_only) and code_only[cursor : cursor + 2] == "::":
                t_pos = cursor + 2
                while t_pos < len(code_only) and code_only[t_pos].isspace():
                    t_pos += 1
                if t_pos < len(code_only) and code_only[t_pos] == "<":
                    t_close = find_matching(code_only, t_pos, "<", ">", mode=LexMode.RUST)
                    if t_close == -1:
                        break
                    turbo_type = clean[t_pos + 1 : t_close].strip()
                    cursor = t_close + 1
                    while cursor < len(code_only) and code_only[cursor].isspace():
                        cursor += 1
            if cursor >= len(code_only) or code_only[cursor] != "(":
                break
            c_open = cursor
            c_close = find_matching(clean, c_open, "(", ")", mode=LexMode.RUST)
            if c_close == -1:
                break
            inner = clean[c_open + 1 : c_close].strip()
            if meth == "with_title":
                title = _eval_rust_str(inner, str_consts)
            elif meth in ("with_annotations", "annotate"):
                annotations.update(_parse_rust_annotations_expr(inner))
            elif meth == "with_input_schema":
                if turbo_type:
                    sch = _schema_from_rust_type_expr(
                        turbo_type, structs, resolve_struct=_resolve_struct
                    )
                    if sch is not None:
                        input_schema = sch
                else:
                    parsed = _parse_json_macro(inner, structs, resolve_struct=_resolve_struct)
                    if parsed is not None:
                        input_schema = parsed
            elif meth in ("with_output_schema", "with_raw_output_schema"):
                if turbo_type:
                    sch = _schema_from_rust_type_expr(
                        turbo_type, structs, resolve_struct=_resolve_struct
                    )
                    if sch is not None:
                        output_schema = sch
                else:
                    output_schema = _parse_json_macro(
                        inner, structs, resolve_struct=_resolve_struct
                    )
            tail_pos = c_close + 1

        _append(
            ToolSpec(
                name=tool_name.strip(),
                description=desc.strip(),
                input_schema=input_schema,
                path=rel_path,
                line=line_of(clean, m.start()),
                source="rust",
                annotations=annotations,
                title=title.strip() if title else None,
                output_schema=output_schema,
            )
        )

    # 3. Manual Tool { ... } struct literals
    for m in _RUST_TOOL_STRUCT_RE.finditer(code_only):
        open_idx = m.end() - 1
        close_idx = find_matching(clean, open_idx, "{", "}", mode=LexMode.RUST)
        if close_idx == -1:
            continue
        fields: dict[str, str] = {}
        for item in split_top_level(clean[open_idx + 1 : close_idx], sep=",", mode=LexMode.RUST):
            if ":" not in item:
                continue
            k, v = (p.strip() for p in item.split(":", 1))
            if _RUST_IDENT_RE.fullmatch(k):
                fields[k] = v
        if "name" not in fields:
            continue
        tool_name = _eval_rust_str(fields["name"], str_consts)
        if not tool_name:
            continue
        title = _eval_rust_str(fields.get("title", ""), str_consts)
        desc = _eval_rust_str(fields.get("description", ""), str_consts) or ""
        input_schema = (
            _parse_json_macro(fields["input_schema"], structs, resolve_struct=_resolve_struct)
            if "input_schema" in fields
            else None
        )
        output_schema = (
            _parse_json_macro(fields["output_schema"], structs, resolve_struct=_resolve_struct)
            if "output_schema" in fields
            else None
        )
        annotations = (
            _parse_rust_annotations_expr(fields["annotations"]) if "annotations" in fields else {}
        )
        _append(
            ToolSpec(
                name=tool_name.strip(),
                description=desc.strip(),
                input_schema=input_schema,
                path=rel_path,
                line=line_of(clean, m.start()),
                source="rust",
                annotations=annotations,
                title=title.strip() if title else None,
                output_schema=output_schema,
            )
        )

    return tools


def _build_rust_crate_resolvers(
    infos: list[_RustFileInfo],
) -> tuple[
    Callable[[_RustFileInfo, str], dict[str, Any] | None],
    Callable[[_RustFileInfo], dict[str, str]],
]:
    mod_structs: dict[tuple[str, ...], dict[str, dict[str, Any]]] = {}
    mod_flatten: dict[tuple[str, ...], dict[str, list[tuple[str, bool]]]] = {}
    mod_aliases: dict[tuple[str, ...], dict[str, str]] = {}
    mod_consts: dict[tuple[str, ...], dict[str, str]] = {}
    mod_reexports: dict[tuple[str, ...], dict[str, tuple[tuple[str, ...], str]]] = {}
    mod_glob_reexports: dict[tuple[str, ...], list[tuple[str, ...]]] = {}
    crate_structs_by_name: dict[str, list[tuple[tuple[str, ...], str]]] = {}
    crate_aliases_by_name: dict[str, list[tuple[tuple[str, ...], str]]] = {}
    crate_consts_by_name: dict[str, list[str]] = {}

    for info in infos:
        mp = info.mod_path
        ms = mod_structs.setdefault(mp, {})
        mf = mod_flatten.setdefault(mp, {})
        for sname, sschema in info.raw_structs.items():
            ms.setdefault(sname, sschema)
            crate_structs_by_name.setdefault(sname, []).append((mp, sname))
        for sname, fspecs in info.flatten_specs.items():
            mf.setdefault(sname, fspecs)
        ma = mod_aliases.setdefault(mp, {})
        for aname, target in info.type_aliases.items():
            ma.setdefault(aname, target)
            crate_aliases_by_name.setdefault(aname, []).append((mp, aname))
        mc = mod_consts.setdefault(mp, {})
        for cname, cval in info.str_consts.items():
            mc.setdefault(cname, cval)
            crate_consts_by_name.setdefault(cname, []).append(cval)
        mr = mod_reexports.setdefault(mp, {})
        mr.update(info.pub_reexports)
        mod_glob_reexports.setdefault(mp, []).extend(info.pub_glob_reexports)

    def _lookup_in_mod(
        mod_path: tuple[str, ...],
        sym: str,
        visited: frozenset[tuple[tuple[str, ...], str]],
        depth: int,
    ) -> dict[str, Any] | None:
        if depth >= _MAX_PARSE_DEPTH:
            return None
        vkey = (mod_path, sym)
        if vkey in visited:
            return None
        next_vis = visited | {vkey}
        if sym in mod_structs.get(mod_path, {}):
            base = mod_structs[mod_path][sym]
            flattens = mod_flatten.get(mod_path, {}).get(sym, [])
            return _merge_flattened_rust_schema(
                base,
                flattens,
                lambda ft, vis, d: _resolve_from_mod(mod_path, ft, next_vis | vis, d),
                frozenset(),
                depth,
            )
        alias_target = mod_aliases.get(mod_path, {}).get(sym)
        if alias_target:
            return _resolve_from_mod(mod_path, alias_target, next_vis, depth + 1)
        reexp = mod_reexports.get(mod_path, {}).get(sym)
        if reexp:
            return _lookup_in_mod(reexp[0], reexp[1], next_vis, depth + 1)
        for gmod in mod_glob_reexports.get(mod_path, []):
            found = _lookup_in_mod(gmod, sym, next_vis, depth + 1)
            if found is not None:
                return found
        return None

    def _resolve_from_mod(
        cur_mod: tuple[str, ...],
        type_expr: str,
        visited: frozenset[tuple[tuple[str, ...], str]],
        depth: int,
    ) -> dict[str, Any] | None:
        if depth >= _MAX_PARSE_DEPTH:
            return None
        bare = _strip_rust_type_path(type_expr)
        if not bare:
            return None
        if "::" in bare:
            segs = [seg.strip() for seg in bare.split("::") if seg.strip()]
            if not segs:
                return None
            sym = segs[-1]
            if segs[0] in ("crate", "super", "self"):
                target_mod = _resolve_rust_mod_prefix(segs[:-1], cur_mod)
                found = _lookup_in_mod(target_mod, sym, visited, depth + 1)
                if found is not None:
                    return found
            else:
                matches = crate_structs_by_name.get(sym, [])
                if len(matches) == 1:
                    return _lookup_in_mod(matches[0][0], matches[0][1], visited, depth + 1)
                a_matches = crate_aliases_by_name.get(sym, [])
                if len(a_matches) == 1:
                    return _lookup_in_mod(a_matches[0][0], a_matches[0][1], visited, depth + 1)
            return None
        found = _lookup_in_mod(cur_mod, bare, visited, depth + 1)
        if found is not None:
            return found
        matches = crate_structs_by_name.get(bare, [])
        if len(matches) == 1:
            return _lookup_in_mod(matches[0][0], matches[0][1], visited, depth + 1)
        a_matches = crate_aliases_by_name.get(bare, [])
        if len(a_matches) == 1:
            return _lookup_in_mod(a_matches[0][0], a_matches[0][1], visited, depth + 1)
        return None

    def _resolve_for_file(
        info: _RustFileInfo,
        type_expr: str,
        visited: frozenset[tuple[tuple[str, ...], str]] = frozenset(),
        depth: int = 0,
    ) -> dict[str, Any] | None:
        if depth >= _MAX_PARSE_DEPTH:
            return None
        bare = _strip_rust_type_path(type_expr)
        if not bare:
            return None
        if "::" in bare:
            segs = [seg.strip() for seg in bare.split("::") if seg.strip()]
            if not segs:
                return None
            sym = segs[-1]
            if segs[0] in ("crate", "super", "self"):
                target_mod = _resolve_rust_mod_prefix(segs[:-1], info.mod_path)
                found = _lookup_in_mod(target_mod, sym, visited, depth)
                if found is not None:
                    return found
            elif segs[0] in info.imported_modules:
                base_mod = info.imported_modules[segs[0]]
                target_mod = (*base_mod, *segs[1:-1])
                found = _lookup_in_mod(target_mod, sym, visited, depth)
                if found is not None:
                    return found
            return _resolve_from_mod(info.mod_path, bare, visited, depth)
        vkey = (info.mod_path, bare)
        if vkey in visited:
            return None
        next_vis = visited | {vkey}
        # 1. File-local struct or alias
        if bare in info.raw_structs:
            return _lookup_in_mod(info.mod_path, bare, visited, depth)
        if bare in info.type_aliases:
            return _resolve_for_file(info, info.type_aliases[bare], next_vis, depth + 1)
        # 2. Explicit `use` symbol/alias import
        imp = info.imported_symbols.get(bare)
        if imp:
            found = _lookup_in_mod(imp[0], imp[1], next_vis, depth + 1)
            if found is not None:
                return found
        # 3. Glob imports
        for gmod in info.glob_modules:
            found = _lookup_in_mod(gmod, bare, next_vis, depth + 1)
            if found is not None:
                return found
        # 4. Same-crate unique fallback
        return _resolve_from_mod(info.mod_path, bare, next_vis, depth + 1)

    def _lookup_const_in_mod(
        mod_path: tuple[str, ...],
        cname: str,
        visited: frozenset[tuple[tuple[str, ...], str]],
    ) -> str | None:
        vkey = (mod_path, cname)
        if vkey in visited or len(visited) >= _MAX_PARSE_DEPTH:
            return None
        if cname in mod_consts.get(mod_path, {}):
            return mod_consts[mod_path][cname]
        reexp = mod_reexports.get(mod_path, {}).get(cname)
        if reexp:
            return _lookup_const_in_mod(reexp[0], reexp[1], visited | {vkey})
        for gmod in mod_glob_reexports.get(mod_path, []):
            found = _lookup_const_in_mod(gmod, cname, visited | {vkey})
            if found is not None:
                return found
        return None

    def _consts_for_file(info: _RustFileInfo) -> dict[str, str]:
        merged: dict[str, str] = {}
        # Unique crate-wide fallback (lowest priority)
        for cname, vals in crate_consts_by_name.items():
            if len(vals) == 1:
                merged[cname] = vals[0]
        # Glob imports
        for gmod in info.glob_modules:
            for cname, cval in mod_consts.get(gmod, {}).items():
                merged[cname] = cval
        # Explicit `use` imports
        for bind_name, (target_mod, orig_name) in info.imported_symbols.items():
            val = _lookup_const_in_mod(target_mod, orig_name, frozenset())
            if val is not None:
                merged[bind_name] = val
        # File-local overrides everything
        merged.update(info.str_consts)
        return merged

    return _resolve_for_file, _consts_for_file


def scan_rust_mcp_files(
    target: Path,
    *,
    ignore_paths: list[str] | None = None,
) -> tuple[list[ToolSpec], list[Finding]]:
    """Scan Rust source files under target for MCP tools and SSE deprecations."""
    tools: list[ToolSpec] = []
    findings: list[Finding] = []
    file_infos: list[_RustFileInfo] = []
    raw_by_path: dict[Path, str] = {}

    # Pass 1: Read, mask comments/strings, strip #[cfg(test)], and index crate symbols.
    for fpath in iter_rust_files(target):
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
                        message=f"Rust file is not valid UTF-8: {read_err[10:]}",
                        path=rel_path,
                    )
                )
            continue
        assert raw is not None
        normalized = raw.replace("\r\n", "\n")
        clean_full = mask_c_comments(normalized, mode=LexMode.RUST)
        code_full = mask_c_strings(clean_full, mode=LexMode.RUST)
        clean_no_tests = _strip_cfg_test_blocks(clean_full, code_only=code_full)
        code_no_tests = _strip_cfg_test_blocks(code_full, code_only=code_full)

        crate_root = _find_rust_crate_root(fpath, target)
        mod_path = _rust_module_path(fpath, crate_root)
        raw_lines = normalized.splitlines()
        raw_structs, flatten_specs = _collect_rust_structs_ext(
            clean_no_tests, code_no_tests, raw_lines
        )
        type_aliases = _collect_rust_type_aliases(code_no_tests)
        str_consts = _collect_rust_str_consts(clean_no_tests)
        imp_syms, imp_mods, globs, pub_reexp, pub_globs = _parse_rust_use_statements(
            code_no_tests, mod_path
        )
        has_mcp_or_sse = bool(
            _RUST_MCP_CONTEXT_RE.search(code_full) or _RUST_SSE_RE.search(code_full)
        )
        raw_by_path[fpath] = normalized
        file_infos.append(
            _RustFileInfo(
                fpath=fpath,
                rel_path=rel_path,
                crate_root=crate_root,
                mod_path=mod_path,
                clean=clean_no_tests,
                code_only=code_no_tests,
                raw_structs=raw_structs,
                flatten_specs=flatten_specs,
                type_aliases=type_aliases,
                str_consts=str_consts,
                imported_symbols=imp_syms,
                imported_modules=imp_mods,
                glob_modules=globs,
                pub_reexports=pub_reexp,
                pub_glob_reexports=pub_globs,
                has_mcp_or_sse=has_mcp_or_sse,
            )
        )

    crates: dict[Path, list[_RustFileInfo]] = {}
    for info in file_infos:
        crates.setdefault(info.crate_root, []).append(info)

    # Pass 2: Extract SSE deprecations and tools using crate-scoped resolvers.
    for crate_infos in crates.values():
        resolve_for_file, consts_for_file = _build_rust_crate_resolvers(crate_infos)
        for info in crate_infos:
            if not info.has_mcp_or_sse:
                continue
            sse_lines: list[int] = []
            for match in _RUST_SSE_RE.finditer(info.code_only):
                prefix = info.code_only[max(0, match.start() - 16) : match.start()]
                if _RUST_SSE_DEF_RE.search(prefix + match.group(0)):
                    continue
                sse_lines.append(line_of(info.code_only, match.start()))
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
            tools.extend(
                extract_rust_tools(
                    raw_by_path[info.fpath],
                    info.rel_path,
                    _clean=info.clean,
                    _code_only=info.code_only,
                    _resolve_struct=lambda expr, _inf=info, _rf=resolve_for_file: _rf(_inf, expr),
                    _extra_consts=consts_for_file(info),
                )
            )

    return tools, findings


class RustMCPScanner:
    """Scanner for Rust MCP servers (rmcp)."""

    name = "rust"

    def scan(
        self,
        target: Path,
        *,
        ignore_paths: list[str] | None = None,
    ) -> ScanResult:
        tools, findings = scan_rust_mcp_files(target, ignore_paths=ignore_paths)
        return ScanResult(tools=tools, findings=findings)
