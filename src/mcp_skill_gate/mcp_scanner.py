"""Layer 0 static scanner for MCP tool schemas (JSON definitions & Python @mcp.tool)."""

from __future__ import annotations

import ast
import hashlib
import json
import math
import os
import re
import tomllib
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any

from mcp_skill_gate.config import path_is_ignored, resolve_server_scope
from mcp_skill_gate.models import Finding, Severity, ToolSpec
from mcp_skill_gate.ts_mcp_scanner import scan_ts_js_mcp_files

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
MAX_SOURCE_BYTES = 2 * 1024 * 1024  # 2 MiB
VALID_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*$")
REVERSE_DNS_SERVER_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+/[a-zA-Z0-9._-]+$")
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")

TEST_FIXTURE_DIRS = frozenset({"tests", "test", "__tests__", "snapshots", "__snapshots__"})

MIN_TOOL_DESCRIPTION_CHARS = 20

RISKY_NAME_TOKENS = frozenset(
    {
        "delete",
        "remove",
        "drop",
        "destroy",
        "purge",
        "wipe",
        "truncate",
        "exec",
        "execute",
        "shell",
        "bash",
        "eval",
        "overwrite",
        "transfer",
        "refund",
    }
)

RISKY_NAME_PHRASES = frozenset(
    {
        "write_file",
        "send_email",
    }
)

_UNAMBIGUOUS_MUTATION_NAME_TOKENS = frozenset(
    {"delete", "remove", "drop", "destroy", "purge", "wipe", "truncate", "overwrite"}
)
_UNAMBIGUOUS_MUTATION_PHRASES = frozenset({"write_file", "append_file", "edit_file"})
_NEGATED_ACTION_RE = re.compile(
    r"\b(?:never|does\s+not|doesn't|do\s+not|don't|cannot|can't|won't|will\s+not|"
    r"not\s+allowed\s+to)\b",
    re.IGNORECASE,
)
_DESTRUCTIVE_DESC_RE = re.compile(
    r"(?:\bpermanently\s+(?:delete|remove|erase|destroy|drop|wipe)\w*"
    r"|\b(?:drop|truncate)\s+(?:a\s+|the\s+)?(?:table|database|schema|collection)\b"
    r"|\b(?:deletes?|removes?|wipes?|erases?)\s+(?:all\s+|target\s+|existing\s+)?"
    r"(?:files?|records?|rows?|director(?:y|ies)|folders?)\b"
    r"|\boverwrites?\s+(?:existing\s+|target\s+)?(?:files?|data|records?)\b"
    r"|\bexecute\s+arbitrary\s+(?:shell|bash|system)\s+commands?\b)",
    re.IGNORECASE,
)
_MUTATING_DESC_RE = re.compile(
    r"(?:\bappends?\s+text\s+to\s+(?:the\s+end\s+of\s+)?a\s+file\b"
    r"|\bcreate\s+a\s+new\s+file\s+or\s+(?:completely\s+)?overwrite\b"
    r"|\bwrites?\s+(?:new\s+)?(?:content|text|data)\s+to\s+(?:a\s+|the\s+)?file\b)",
    re.IGNORECASE,
)

_ANNOTATION_HINT_ALIASES: dict[str, str] = {
    "readOnlyHint": "readOnlyHint",
    "read_only_hint": "readOnlyHint",
    "destructiveHint": "destructiveHint",
    "destructive_hint": "destructiveHint",
    "idempotentHint": "idempotentHint",
    "idempotent_hint": "idempotentHint",
    "openWorldHint": "openWorldHint",
    "open_world_hint": "openWorldHint",
}
_ARRAY_TYPE_NAMES = frozenset(
    {"list", "List", "Sequence", "Iterable", "set", "Set", "frozenset", "tuple", "Tuple"}
)
_OBJECT_TYPE_NAMES = frozenset({"dict", "Dict", "Mapping", "MutableMapping"})

GUARDRAIL_CUES = (
    "confirm",
    "dry_run",
    "dry-run",
    "preview",
    "approve",
    "approval",
    "require_confirmation",
    "safety",
    "guardrail",
    "warning",
    "irreversible",
    "only when explicitly",
    "确认",
    "二次确认",
    "用户确认",
    "人工确认",
    "不可逆",
    "试运行",
    "预演",
    "预览",
    "审批",
    "批准",
    "安全提示",
    "危险操作",
    "谨慎",
    "仅在明确",
)


def _display_path(path: Path, base: Path) -> str:
    try:
        if base.is_dir():
            return path.relative_to(base).as_posix()
        return path.name
    except ValueError:
        return path.as_posix()


def _iter_files(root: Path, suffix: str) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix == suffix else []
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and d not in TEST_FIXTURE_DIRS
        )
        base = Path(dirpath)
        for fname in sorted(filenames):
            if fname.endswith(suffix):
                files.append(base / fname)
    return files


def _strip_jsonc(raw: str) -> str:
    """Strip // and /* */ comments and trailing commas from JSONC text."""
    out: list[str] = []
    n = len(raw)
    i = 0
    in_str = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(raw[i + 1])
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
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                if raw[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    # Remove trailing commas before } or ] outside strings
    res: list[str] = []
    in_str = False
    i = 0
    m = len(cleaned)
    while i < m:
        ch = cleaned[i]
        if in_str:
            res.append(ch)
            if ch == "\\" and i + 1 < m:
                res.append(cleaned[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            res.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and cleaned[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < m and cleaned[j] in ("}", "]"):
                i += 1
                continue
        res.append(ch)
        i += 1
    return "".join(res)


def _read_text_safe(path: Path) -> tuple[str | None, str | None]:
    """Read a UTF-8 text file safely with size cap and binary skip."""
    try:
        if path.stat().st_size > MAX_SOURCE_BYTES:
            return None, "too_large"
        raw_bytes = path.read_bytes()
    except OSError as exc:
        return None, f"os_error: {exc}"
    if b"\x00" in raw_bytes[:4096]:
        return None, "binary"
    try:
        return raw_bytes.decode("utf-8-sig"), None
    except UnicodeDecodeError as exc:
        return None, f"encoding: {exc}"


def _looks_like_mcp_tool_dict(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    return "name" in obj and any(
        k in obj
        for k in ("inputSchema", "input_schema", "outputSchema", "output_schema", "annotations")
    )


def _extract_json_tools(data: Any, filename: str = "") -> list[dict[str, Any]]:
    fname_lower = filename.lower()
    is_tool_filename = "tool" in fname_lower or "mcp" in fname_lower
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        items = [item for item in data["tools"] if isinstance(item, dict)]
        if not items:
            return []
        if is_tool_filename or any(_looks_like_mcp_tool_dict(item) for item in items):
            return items
        return []
    if isinstance(data, list) and data:
        if all(_looks_like_mcp_tool_dict(item) for item in data) or (
            is_tool_filename and all(isinstance(item, dict) and "name" in item for item in data)
        ):
            return data
    return []


def _eval_str_expr(expr: ast.expr | None, str_consts: dict[str, str]) -> str | None:
    """Resolve simple string literals, module-level constants, concatenation, and str.join."""
    if expr is None:
        return None
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name):
        return str_consts.get(expr.id)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left = _eval_str_expr(expr.left, str_consts)
        right = _eval_str_expr(expr.right, str_consts)
        if left is not None and right is not None:
            return left + right
        return None
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "join"
        and len(expr.args) == 1
        and isinstance(expr.args[0], (ast.List, ast.Tuple))
    ):
        sep = _eval_str_expr(expr.func.value, str_consts)
        if sep is None:
            return None
        parts: list[str] = []
        for elt in expr.args[0].elts:
            val = _eval_str_expr(elt, str_consts)
            if val is None:
                return None
            parts.append(val)
        return sep.join(parts)
    return None


def _collect_const_strings(tree: ast.AST) -> dict[str, str]:
    """Collect module-level string constant assignments."""
    consts: dict[str, str] = {}
    for stmt in getattr(tree, "body", []):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name):
                val = _eval_str_expr(stmt.value, consts)
                if val is not None:
                    consts[target.id] = val
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value is not None
        ):
            val = _eval_str_expr(stmt.value, consts)
            if val is not None:
                consts[stmt.target.id] = val
    return consts


def _is_mcp_tool_decorator(decorator: ast.expr) -> bool:
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    if isinstance(target, ast.Attribute):
        return target.attr == "tool"
    if isinstance(target, ast.Name):
        return target.id == "tool"
    return False


def _decorator_kwarg_str(
    decorator: ast.expr, key: str, str_consts: dict[str, str] | None = None
) -> str | None:
    if not isinstance(decorator, ast.Call):
        return None
    consts = str_consts or {}
    for kw in decorator.keywords:
        if kw.arg == key:
            return _eval_str_expr(kw.value, consts)
    return None


def _extract_annotations_from_expr(
    expr: ast.expr | None,
    const_annotations: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Extract boolean MCP annotation hints from dicts, ToolAnnotations(...), or const refs."""
    if expr is None:
        return {}
    if isinstance(expr, ast.Name) and const_annotations and expr.id in const_annotations:
        return dict(const_annotations[expr.id])
    out: dict[str, Any] = {}
    if isinstance(expr, ast.Dict):
        for k_node, v_node in zip(expr.keys, expr.values, strict=False):
            if (
                isinstance(k_node, ast.Constant)
                and isinstance(k_node.value, str)
                and k_node.value in _ANNOTATION_HINT_ALIASES
                and isinstance(v_node, ast.Constant)
                and isinstance(v_node.value, bool)
            ):
                out[_ANNOTATION_HINT_ALIASES[k_node.value]] = v_node.value
    elif isinstance(expr, ast.Call):
        for kw in expr.keywords:
            if (
                kw.arg in _ANNOTATION_HINT_ALIASES
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, bool)
            ):
                out[_ANNOTATION_HINT_ALIASES[kw.arg]] = kw.value.value
    return out


def _is_tool_annotations_call(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    func = expr.func
    return (isinstance(func, ast.Name) and func.id == "ToolAnnotations") or (
        isinstance(func, ast.Attribute) and func.attr == "ToolAnnotations"
    )


def _collect_const_annotations(tree: ast.AST) -> dict[str, dict[str, Any]]:
    """Collect module-level ToolAnnotations(...) or annotation dict constants."""
    consts: dict[str, dict[str, Any]] = {}
    for stmt in getattr(tree, "body", []):
        name: str | None = None
        value: ast.expr | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            if isinstance(stmt.targets[0], ast.Name):
                name = stmt.targets[0].id
                value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            value = stmt.value
        if name is None or value is None:
            continue
        if _is_tool_annotations_call(value) or isinstance(value, ast.Dict):
            extracted = _extract_annotations_from_expr(value)
            if extracted:
                consts[name] = extracted
    return consts


def _collect_const_scalars(tree: ast.AST) -> dict[str, Any]:
    """Collect module-level literal scalar constants (int, float, bool, str, None)."""
    consts: dict[str, Any] = {}
    for stmt in getattr(tree, "body", []):
        name: str | None = None
        value: ast.expr | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            if isinstance(stmt.targets[0], ast.Name):
                name = stmt.targets[0].id
                value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            value = stmt.value
        if name is None or value is None:
            continue
        try:
            lit = ast.literal_eval(value)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            continue
        if lit is None or isinstance(lit, (int, float, bool, str)):
            consts[name] = lit
    return consts


_TYPE_WRAPPER_NAMES = frozenset({"Annotated", "Optional", "Union", "Literal"})
_BUILTIN_TYPE_NAMES = (
    frozenset({"str", "int", "float", "bool", "Any", "object", "Context"})
    | _ARRAY_TYPE_NAMES
    | _OBJECT_TYPE_NAMES
)


def _is_type_alias_expr(value: ast.expr, known_aliases: dict[str, ast.expr]) -> bool:
    if isinstance(value, ast.Subscript):
        outer = _outer_type_name(value.value)
        return outer in (_TYPE_WRAPPER_NAMES | _ARRAY_TYPE_NAMES | _OBJECT_TYPE_NAMES)
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.BitOr):
        return True
    if isinstance(value, ast.Name):
        return value.id in _BUILTIN_TYPE_NAMES or value.id in known_aliases
    return False


def _collect_type_aliases(tree: ast.AST) -> dict[str, ast.expr]:
    """Collect module-level Python type aliases (PEP 695, TypeAlias, and simple assignments)."""
    aliases: dict[str, ast.expr] = {}
    for stmt in getattr(tree, "body", []):
        if hasattr(ast, "TypeAlias") and isinstance(stmt, ast.TypeAlias):
            if isinstance(stmt.name, ast.Name):
                aliases[stmt.name.id] = stmt.value
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name) and _is_type_alias_expr(stmt.value, aliases):
                aliases[target.id] = stmt.value
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value is not None
        ):
            ann_name = _outer_type_name(stmt.annotation)
            if ann_name == "TypeAlias" or _is_type_alias_expr(stmt.value, aliases):
                aliases[stmt.target.id] = stmt.value
    return aliases


def _resolve_type_alias(
    annotation: ast.expr | None,
    type_aliases: dict[str, ast.expr] | None,
    *,
    _depth: int = 0,
) -> ast.expr | None:
    if annotation is None or not type_aliases or _depth >= 6:
        return annotation
    cur: ast.expr = annotation
    seen: set[str] = set()
    for _ in range(6 - _depth):
        if isinstance(cur, ast.Constant) and isinstance(cur.value, str):
            try:
                cur = ast.parse(cur.value, mode="eval").body
            except SyntaxError:
                return cur
        if isinstance(cur, ast.Name) and cur.id in type_aliases:
            if cur.id in seen:
                return cur
            seen.add(cur.id)
            cur = type_aliases[cur.id]
            continue
        break
    return cur


def _outer_type_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _is_none_node(node: ast.expr) -> bool:
    return (isinstance(node, ast.Constant) and node.value is None) or (
        isinstance(node, ast.Name) and node.id == "None"
    )


def _annotation_to_json_type(
    node: ast.expr | None,
    type_aliases: dict[str, ast.expr] | None = None,
    _depth: int = 0,
) -> str | None:
    """Map a Python AST type annotation node to a JSON Schema type name (or None if untyped)."""
    if node is None or _depth >= 8:
        return None

    # Forward-reference string annotation (e.g. "list[str]")
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            parsed = ast.parse(node.value, mode="eval").body
        except SyntaxError:
            return None
        return _annotation_to_json_type(parsed, type_aliases, _depth + 1)

    resolved = _resolve_type_alias(node, type_aliases, _depth=_depth)
    if resolved is not None and resolved is not node:
        return _annotation_to_json_type(resolved, type_aliases, _depth + 1)

    if _is_none_node(node):
        return None

    # PEP 604 union syntax: X | Y
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = None if _is_none_node(node.left) else node.left
        right = None if _is_none_node(node.right) else node.right
        if left is not None:
            return _annotation_to_json_type(left, type_aliases, _depth + 1)
        return _annotation_to_json_type(right, type_aliases, _depth + 1)

    if isinstance(node, ast.Subscript):
        outer = _outer_type_name(node.value)
        if outer in ("Optional", "Annotated"):
            inner = (
                node.slice.elts[0]
                if isinstance(node.slice, ast.Tuple) and node.slice.elts
                else node.slice
            )
            return _annotation_to_json_type(inner, type_aliases, _depth + 1)
        if outer == "Union":
            elts = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            for elt in elts:
                if not _is_none_node(elt):
                    return _annotation_to_json_type(elt, type_aliases, _depth + 1)
            return None
        if outer in _ARRAY_TYPE_NAMES:
            return "array"
        if outer in _OBJECT_TYPE_NAMES:
            return "object"
        if outer == "Literal":
            return "string"
        if outer is not None:
            return "string"
        return None

    name = _outer_type_name(node)
    if name is None:
        return None
    if name == "str":
        return "string"
    if name == "int":
        return "integer"
    if name == "float":
        return "number"
    if name == "bool":
        return "boolean"
    if name in _ARRAY_TYPE_NAMES:
        return "array"
    if name in _OBJECT_TYPE_NAMES:
        return "object"
    if name in ("Any", "object"):
        return None
    return "string"


def _is_context_annotation(
    annotation: ast.expr | None,
    type_aliases: dict[str, ast.expr] | None = None,
    _depth: int = 0,
) -> bool:
    """Return True if annotation represents an injected MCP Context parameter."""
    if annotation is None or _depth >= 8:
        return False
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        try:
            annotation = ast.parse(annotation.value, mode="eval").body
        except SyntaxError:
            return False
    resolved = _resolve_type_alias(annotation, type_aliases, _depth=_depth)
    if resolved is not None and resolved is not annotation:
        return _is_context_annotation(resolved, type_aliases, _depth + 1)
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _is_context_annotation(
            annotation.left, type_aliases, _depth + 1
        ) or _is_context_annotation(annotation.right, type_aliases, _depth + 1)
    if isinstance(annotation, ast.Subscript):
        outer = _outer_type_name(annotation.value)
        if outer in ("Optional", "Annotated"):
            inner = (
                annotation.slice.elts[0]
                if isinstance(annotation.slice, ast.Tuple) and annotation.slice.elts
                else annotation.slice
            )
            return _is_context_annotation(inner, type_aliases, _depth + 1)
        return outer == "Context"
    return _outer_type_name(annotation) == "Context"


def _is_risky_tool_name(name: str) -> bool:
    spaced = _CAMEL_SPLIT_RE.sub(r"\1_\2", name)
    tokens = [tok for tok in _TOKEN_SPLIT_RE.split(spaced.lower()) if tok]
    if any(tok in RISKY_NAME_TOKENS for tok in tokens):
        return True
    bigrams = {f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)}
    return bool(bigrams & RISKY_NAME_PHRASES)


_READ_ONLY_LEADING_VERBS = frozenset(
    {
        "get",
        "list",
        "read",
        "fetch",
        "find",
        "search",
        "query",
        "show",
        "describe",
        "inspect",
        "view",
        "check",
        "count",
        "stat",
        "head",
        "is",
        "has",
        "can",
    }
)


def _is_unambiguous_mutation_name(name: str) -> bool:
    spaced = _CAMEL_SPLIT_RE.sub(r"\1_\2", name)
    tokens = [tok for tok in _TOKEN_SPLIT_RE.split(spaced.lower()) if tok]
    if tokens and tokens[0] in _READ_ONLY_LEADING_VERBS:
        return False
    if any(tok in _UNAMBIGUOUS_MUTATION_NAME_TOKENS for tok in tokens):
        return True
    bigrams = {f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)}
    return bool(bigrams & _UNAMBIGUOUS_MUTATION_PHRASES)


def _desc_has_non_negated(desc: str, pattern: re.Pattern[str]) -> bool:
    if not desc:
        return False
    for sentence in re.split(r"[.;!?\n]+", desc):
        match = pattern.search(sentence)
        if not match:
            continue
        prefix = sentence[: match.start()]
        if _NEGATED_ACTION_RE.search(prefix):
            continue
        return True
    return False


def _has_destructive_description(desc: str) -> bool:
    return _desc_has_non_negated(desc, _DESTRUCTIVE_DESC_RE)


def _has_mutating_description(desc: str) -> bool:
    return _has_destructive_description(desc) or _desc_has_non_negated(desc, _MUTATING_DESC_RE)


def _find_python_sse_line(tree: ast.AST) -> int | None:
    """Detect deprecated HTTP+SSE MCP transport usage via AST (ignoring comments/docstrings)."""
    lines: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "sse" or mod.endswith(".sse"):
                if any(alias.name == "SseServerTransport" for alias in node.names):
                    lines.append(node.lineno)
                elif mod.endswith("mcp.server.sse"):
                    lines.append(node.lineno)
            elif any(alias.name == "SseServerTransport" for alias in node.names):
                lines.append(node.lineno)
        elif isinstance(node, ast.Import):
            if any(
                alias.name == "mcp.server.sse" or alias.name.endswith(".mcp.server.sse")
                for alias in node.names
            ):
                lines.append(node.lineno)
        elif isinstance(node, ast.Name) and node.id == "SseServerTransport":
            lines.append(node.lineno)
        elif isinstance(node, ast.Attribute) and node.attr in ("SseServerTransport", "sse_app"):
            lines.append(node.lineno)
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if (
                    kw.arg == "transport"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                    and kw.value.value.lower() == "sse"
                ):
                    lines.append(node.lineno)
    return min(lines) if lines else None


def _is_json_safe(val: Any) -> bool:
    """Return True if value is strictly JSON-serializable (no sets, bytes, or non-finite floats)."""
    if val is None or isinstance(val, (str, bool, int)):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    if isinstance(val, list):
        return all(_is_json_safe(item) for item in val)
    if isinstance(val, dict):
        return all(isinstance(k, str) and _is_json_safe(v) for k, v in val.items())
    return False


def _literal_dict(expr: ast.expr | None) -> dict[str, Any] | None:
    if expr is None:
        return None
    try:
        val = ast.literal_eval(expr)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None
    return val if isinstance(val, dict) and _is_json_safe(val) else None


def _collect_const_dicts(tree: ast.AST) -> dict[str, dict[str, Any]]:
    const_dicts: dict[str, dict[str, Any]] = {}
    if not isinstance(tree, ast.Module):
        return const_dicts
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            val_dict = _literal_dict(stmt.value)
            if val_dict is None:
                continue
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    const_dicts[target.id] = val_dict
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value is not None
        ):
            val_dict = _literal_dict(stmt.value)
            if val_dict is not None:
                const_dicts[stmt.target.id] = val_dict
    return const_dicts


_NON_MCP_TOOL_PACKAGES = frozenset({"langchain", "langchain_core", "crewai", "pydantic_ai"})


def _is_non_mcp_framework_module(tree: ast.AST, raw_lower: str) -> bool:
    if "mcp" in raw_lower or "fastmcp" in raw_lower:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in _NON_MCP_TOOL_PACKAGES:
                    return True
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            if root in _NON_MCP_TOOL_PACKAGES:
                return True
    return False


def _is_bare_tool_decorator(decorator: ast.expr) -> bool:
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    return isinstance(target, ast.Name) and target.id == "tool"


def _extract_annotated_description(
    annotation: ast.expr | None,
    str_consts: dict[str, str] | None = None,
    type_aliases: dict[str, ast.expr] | None = None,
    _depth: int = 0,
) -> str | None:
    """Extract parameter description from Annotated[T, Field(description=...)] or string meta."""
    if annotation is None or _depth >= 8:
        return None
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        try:
            annotation = ast.parse(annotation.value, mode="eval").body
        except SyntaxError:
            return None
    resolved = _resolve_type_alias(annotation, type_aliases, _depth=_depth)
    if resolved is not None and resolved is not annotation:
        return _extract_annotated_description(resolved, str_consts, type_aliases, _depth + 1)
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _extract_annotated_description(
            annotation.left, str_consts, type_aliases, _depth + 1
        ) or _extract_annotated_description(
            annotation.right, str_consts, type_aliases, _depth + 1
        )
    if not isinstance(annotation, ast.Subscript):
        return None
    outer = _outer_type_name(annotation.value)
    if outer == "Optional":
        return _extract_annotated_description(
            annotation.slice, str_consts, type_aliases, _depth + 1
        )
    if outer != "Annotated":
        return None
    if not isinstance(annotation.slice, ast.Tuple) or len(annotation.slice.elts) < 2:
        return None
    consts = str_consts or {}
    for meta in annotation.slice.elts[1:]:
        if isinstance(meta, ast.Constant) and isinstance(meta.value, str) and meta.value.strip():
            return meta.value.strip()
        if isinstance(meta, ast.Call):
            for kw in meta.keywords:
                if kw.arg == "description":
                    val = _eval_str_expr(kw.value, consts)
                    if val is not None and val.strip():
                        return val.strip()
    return None


def _extract_field_description(
    expr: ast.expr | None, str_consts: dict[str, str] | None = None
) -> str | None:
    """Extract description keyword from a Field(description=...) call expression."""
    if not isinstance(expr, ast.Call):
        return None
    consts = str_consts or {}
    for kw in expr.keywords:
        if kw.arg == "description":
            val = _eval_str_expr(kw.value, consts)
            if val is not None and val.strip():
                return val.strip()
    return None


def _extract_literal_enum(
    annotation: ast.expr | None,
    type_aliases: dict[str, ast.expr] | None = None,
    _depth: int = 0,
) -> list[Any] | None:
    """Extract constant values from Literal[...] annotations (incl. Optional/Annotated)."""
    if annotation is None or _depth >= 8:
        return None
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        try:
            annotation = ast.parse(annotation.value, mode="eval").body
        except SyntaxError:
            return None
    resolved = _resolve_type_alias(annotation, type_aliases, _depth=_depth)
    if resolved is not None and resolved is not annotation:
        return _extract_literal_enum(resolved, type_aliases, _depth + 1)
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        left = None if _is_none_node(annotation.left) else annotation.left
        right = None if _is_none_node(annotation.right) else annotation.right
        return (
            _extract_literal_enum(left, type_aliases, _depth + 1)
            if left is not None
            else _extract_literal_enum(right, type_aliases, _depth + 1)
        )
    if isinstance(annotation, ast.Subscript):
        outer = _outer_type_name(annotation.value)
        if outer in ("Optional", "Annotated"):
            inner = (
                annotation.slice.elts[0]
                if isinstance(annotation.slice, ast.Tuple) and annotation.slice.elts
                else annotation.slice
            )
            return _extract_literal_enum(inner, type_aliases, _depth + 1)
        if outer == "Literal":
            elts = (
                annotation.slice.elts
                if isinstance(annotation.slice, ast.Tuple)
                else [annotation.slice]
            )
            vals: list[Any] = []
            for elt in elts:
                if isinstance(elt, ast.Constant) and _is_json_safe(elt.value):
                    vals.append(elt.value)
                else:
                    return None
            return vals or None
    return None


def _is_pydantic_field_call(expr: ast.expr | None) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    func = expr.func
    if isinstance(func, ast.Name) and func.id == "Field":
        return True
    return isinstance(func, ast.Attribute) and func.attr == "Field"


def _is_pydantic_required_field(expr: ast.expr | None) -> bool:
    """Return True if a Pydantic Field(...) default expression still marks the param required."""
    if not _is_pydantic_field_call(expr):
        return False
    assert isinstance(expr, ast.Call)
    kw_map = {kw.arg: kw.value for kw in expr.keywords if kw.arg}
    if "default_factory" in kw_map:
        return False
    if "default" in kw_map:
        val = kw_map["default"]
        return isinstance(val, ast.Constant) and val.value is Ellipsis
    if expr.args:
        arg0 = expr.args[0]
        return isinstance(arg0, ast.Constant) and arg0.value is Ellipsis
    return True


def _extract_literal_default(
    expr: ast.expr | None,
    const_scalars: dict[str, Any] | None = None,
) -> tuple[bool, Any]:
    """Extract a static literal default from a Python parameter default or Field(default=...)."""
    if expr is None:
        return False, None
    target = expr
    if isinstance(expr, ast.Call):
        found = None
        for kw in expr.keywords:
            if kw.arg == "default":
                found = kw.value
                break
        if found is None and expr.args and _is_pydantic_field_call(expr):
            found = expr.args[0]
        if found is None:
            return False, None
        target = found
    if isinstance(target, ast.Name) and const_scalars and target.id in const_scalars:
        val = const_scalars[target.id]
        return (True, val) if _is_json_safe(val) else (False, None)
    try:
        val = ast.literal_eval(target)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return False, None
    if (isinstance(val, (str, int, float, bool, list, dict)) or val is None) and _is_json_safe(val):
        return True, val
    return False, None


def _is_overload_func(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Name) and target.id == "overload":
            return True
        if isinstance(target, ast.Attribute) and target.attr == "overload":
            return True
    return False


def _is_method_func(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    pos = list(node.args.posonlyargs) + list(node.args.args)
    return bool(pos and pos[0].arg in {"self", "cls"})


def _build_python_func_tool(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel_path: str,
    *,
    tool_name: str,
    tool_title: str | None = None,
    tool_version: str | None = None,
    description: str = "",
    tool_annotations: dict[str, Any] | None = None,
    str_consts: dict[str, str] | None = None,
    type_aliases: dict[str, ast.expr] | None = None,
    const_scalars: dict[str, Any] | None = None,
) -> ToolSpec:
    properties: dict[str, Any] = {}
    required: list[str] = []

    positional = list(node.args.posonlyargs) + list(node.args.args)
    defaults_offset = len(positional) - len(node.args.defaults)
    param_specs: list[tuple[ast.arg, bool, ast.expr | None]] = []
    for idx, arg in enumerate(positional):
        if idx < defaults_offset:
            param_specs.append((arg, True, None))
        else:
            param_specs.append((arg, False, node.args.defaults[idx - defaults_offset]))
    for kw_arg, kw_default in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=False):
        param_specs.append((kw_arg, kw_default is None, kw_default))

    for arg, is_required, arg_default in param_specs:
        if arg.arg in {"self", "cls", "ctx", "context"} or _is_context_annotation(
            arg.annotation, type_aliases
        ):
            continue
        if not is_required and arg_default is not None and _is_pydantic_required_field(arg_default):
            is_required = True
        prop: dict[str, Any] = {}
        if arg.annotation is not None:
            prop["pythonType"] = ast.unparse(arg.annotation)
            mapped = _annotation_to_json_type(arg.annotation, type_aliases)
            if mapped is not None:
                prop["type"] = mapped
            enum_vals = _extract_literal_enum(arg.annotation, type_aliases)
            if enum_vals is not None:
                prop["enum"] = enum_vals
            param_desc = _extract_annotated_description(arg.annotation, str_consts, type_aliases)
            if param_desc:
                prop["description"] = param_desc
        if "description" not in prop and arg_default is not None:
            default_desc = _extract_field_description(arg_default, str_consts)
            if default_desc:
                prop["description"] = default_desc
        if arg_default is not None:
            has_def, def_val = _extract_literal_default(arg_default, const_scalars)
            if has_def:
                prop["default"] = def_val
        properties[arg.arg] = prop
        if is_required:
            required.append(arg.arg)

    schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "required": required,
    }
    return ToolSpec(
        name=tool_name.strip(),
        description=description.strip(),
        input_schema=schema,
        path=rel_path,
        line=node.lineno,
        source="python",
        annotations=dict(tool_annotations or {}),
        title=tool_title.strip() if tool_title else None,
        version=tool_version.strip() if tool_version else None,
    )


def _python_tools_from_ast(
    tree: ast.AST, rel_path: str, *, raw_lower: str = ""
) -> list[ToolSpec]:
    tools: list[ToolSpec] = []
    const_dicts = _collect_const_dicts(tree)
    str_consts = _collect_const_strings(tree)
    const_annotations = _collect_const_annotations(tree)
    const_scalars = _collect_const_scalars(tree)
    type_aliases = _collect_type_aliases(tree)
    skip_bare_tool = _is_non_mcp_framework_module(tree, raw_lower)
    funcs_by_name: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    seen_tool_lines: set[tuple[str, int]] = set()

    def _resolve_dict(expr: ast.expr | None) -> dict[str, Any] | None:
        if expr is None:
            return None
        if isinstance(expr, ast.Name) and expr.id in const_dicts:
            return const_dicts[expr.id]
        return _literal_dict(expr)

    def _collect_standalone_funcs(node: ast.AST, *, in_class: bool = False) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                _collect_standalone_funcs(child, in_class=True)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not in_class and not _is_overload_func(child) and not _is_method_func(child):
                    funcs_by_name.setdefault(child.name, child)
                _collect_standalone_funcs(child, in_class=False)
            else:
                _collect_standalone_funcs(child, in_class=in_class)

    _collect_standalone_funcs(tree)

    def _walk_for_tools(node: ast.AST, enclosing_params: frozenset[str]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not _is_overload_func(node):
                matched_dec = next(
                    (d for d in node.decorator_list if _is_mcp_tool_decorator(d)), None
                )
                if matched_dec is not None and not skip_bare_tool:
                    tool_name = _decorator_kwarg_str(matched_dec, "name", str_consts) or node.name
                    tool_title = _decorator_kwarg_str(matched_dec, "title", str_consts)
                    tool_version = _decorator_kwarg_str(matched_dec, "version", str_consts)
                    description = _decorator_kwarg_str(matched_dec, "description", str_consts) or (
                        ast.get_docstring(node) or ""
                    )

                    tool_annotations: dict[str, Any] = {}
                    if isinstance(matched_dec, ast.Call):
                        for kw in matched_dec.keywords:
                            if kw.arg == "annotations":
                                tool_annotations = _extract_annotations_from_expr(
                                    kw.value, const_annotations
                                )
                                break

                    spec = _build_python_func_tool(
                        node,
                        rel_path,
                        tool_name=tool_name,
                        tool_title=tool_title,
                        tool_version=tool_version,
                        description=description,
                        tool_annotations=tool_annotations,
                        str_consts=str_consts,
                        type_aliases=type_aliases,
                        const_scalars=const_scalars,
                    )
                    seen_tool_lines.add((spec.name, node.lineno))
                    tools.append(spec)
            fn_params = frozenset(
                a.arg
                for a in (
                    list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
                )
            )
            child_params = enclosing_params | fn_params
            for child in ast.iter_child_nodes(node):
                _walk_for_tools(child, child_params)
            return

        if isinstance(node, ast.Call):
            func = node.func
            # Support mcp.add_tool(fn, name=..., description=...) registrations
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "add_tool"
                and node.args
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in funcs_by_name
                and node.args[0].id not in enclosing_params
            ):
                fn_node = funcs_by_name[node.args[0].id]
                kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                name_val = _eval_str_expr(kw_map.get("name"), str_consts) or fn_node.name
                desc_val = _eval_str_expr(kw_map.get("description"), str_consts) or (
                    ast.get_docstring(fn_node) or ""
                )
                title_val = _eval_str_expr(kw_map.get("title"), str_consts)
                ann_dict = _extract_annotations_from_expr(
                    kw_map.get("annotations"), const_annotations
                )
                key = (name_val.strip(), fn_node.lineno)
                if key not in seen_tool_lines:
                    seen_tool_lines.add(key)
                    tools.append(
                        _build_python_func_tool(
                            fn_node,
                            rel_path,
                            tool_name=name_val,
                            tool_title=title_val,
                            description=desc_val,
                            tool_annotations=ann_dict,
                            str_consts=str_consts,
                            type_aliases=type_aliases,
                            const_scalars=const_scalars,
                        )
                    )
            else:
                # Support low-level SDK types.Tool(name=..., description=..., inputSchema=...)
                is_tool_ctor = (isinstance(func, ast.Name) and func.id == "Tool") or (
                    isinstance(func, ast.Attribute) and func.attr == "Tool"
                )
                if is_tool_ctor and not skip_bare_tool:
                    kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                    name_val = _eval_str_expr(kw_map.get("name"), str_consts)
                    if name_val and (
                        "description" in kw_map
                        or "inputSchema" in kw_map
                        or "input_schema" in kw_map
                    ):
                        desc_val = _eval_str_expr(kw_map.get("description"), str_consts) or ""
                        title_val = _eval_str_expr(kw_map.get("title"), str_consts)
                        schema_node = kw_map.get("inputSchema", kw_map.get("input_schema"))
                        schema_dict = _resolve_dict(schema_node)
                        ann_dict = _extract_annotations_from_expr(
                            kw_map.get("annotations"), const_annotations
                        )
                        out_node = kw_map.get("outputSchema", kw_map.get("output_schema"))
                        output_schema: Any = None
                        if out_node is not None:
                            if isinstance(out_node, ast.Constant) and out_node.value is None:
                                output_schema = "null"
                            else:
                                output_schema = _resolve_dict(out_node)
                        tools.append(
                            ToolSpec(
                                name=name_val.strip(),
                                description=desc_val.strip(),
                                input_schema=schema_dict,
                                path=rel_path,
                                line=node.lineno,
                                source="python",
                                annotations=ann_dict,
                                title=title_val.strip() if title_val else None,
                                output_schema=output_schema,
                            )
                        )

        for child in ast.iter_child_nodes(node):
            _walk_for_tools(child, enclosing_params)

    _walk_for_tools(tree, frozenset())
    return tools


def _audit_single_tool(tool: ToolSpec, findings: list[Finding]) -> None:
    if not tool.name:
        findings.append(
            Finding(
                rule_id="MCP_EMPTY_NAME",
                severity=Severity.ERROR,
                category="mcp",
                message="MCP tool definition has an empty `name`.",
                path=tool.path,
                line=tool.line,
                suggestion="Set a non-empty snake_case or kebab-case tool `name`.",
            )
        )
        return

    if not VALID_TOOL_NAME_RE.match(tool.name):
        findings.append(
            Finding(
                rule_id="MCP_INVALID_NAME",
                severity=Severity.WARNING,
                category="mcp",
                message=(
                    f"Tool name `{tool.name}` does not follow lowercase "
                    "snake_case/kebab-case conventions."
                ),
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion=f"Rename `{tool.name}` to lowercase snake_case or kebab-case.",
            )
        )

    if not tool.description:
        findings.append(
            Finding(
                rule_id="MCP_MISSING_DESCRIPTION",
                severity=Severity.ERROR,
                category="mcp",
                message=f"Tool `{tool.name}` is missing a description.",
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion=(
                    "Add a concise description stating purpose, inputs, and boundaries."
                ),
            )
        )
    elif len(tool.description) < MIN_TOOL_DESCRIPTION_CHARS:
        findings.append(
            Finding(
                rule_id="MCP_SHORT_DESCRIPTION",
                severity=Severity.WARNING,
                category="mcp",
                message=(
                    f"Tool `{tool.name}` description is very short "
                    f"({len(tool.description)} chars < {MIN_TOOL_DESCRIPTION_CHARS})."
                ),
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion="Expand the description with parameters and routing boundaries.",
            )
        )

    schema = tool.input_schema
    if schema is None:
        findings.append(
            Finding(
                rule_id="MCP_MISSING_SCHEMA",
                severity=Severity.WARNING,
                category="mcp",
                message=f"Tool `{tool.name}` has no `inputSchema`.",
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion="Provide a JSON Schema object describing accepted arguments.",
            )
        )
    elif isinstance(schema, dict):
        props = schema.get("properties")
        if props is None and schema.get("type") == "object":
            # MCP 2026-07-28 recommends {"type": "object", "additionalProperties": false}
            # for zero-argument tools; composite/ref schemas also specify shape elsewhere.
            if schema.get("additionalProperties") is not False and not any(
                k in schema for k in ("oneOf", "anyOf", "allOf", "$ref")
            ):
                findings.append(
                    Finding(
                        rule_id="MCP_LOOSE_OBJECT_SCHEMA",
                        severity=Severity.WARNING,
                        category="mcp",
                        message=(
                            f"Tool `{tool.name}` declares an object schema without `properties`."
                        ),
                        path=tool.path,
                        line=tool.line,
                        target=tool.name,
                        suggestion=(
                            'Add `properties`, or use '
                            '`{"type": "object", "additionalProperties": false}` '
                            "for zero-argument tools."
                        ),
                    )
                )
        elif isinstance(props, dict):
            if schema.get("additionalProperties") is True:
                findings.append(
                    Finding(
                        rule_id="MCP_LOOSE_OBJECT_SCHEMA",
                        severity=Severity.INFO,
                        category="mcp",
                        message=(
                            f"Tool `{tool.name}` allows `additionalProperties: true`."
                        ),
                        path=tool.path,
                        line=tool.line,
                        target=tool.name,
                    )
                )
            for prop_name, prop_def in props.items():
                if not isinstance(prop_def, dict):
                    findings.append(
                        Finding(
                            rule_id="MCP_UNTYPED_SCHEMA",
                            severity=Severity.WARNING,
                            category="mcp",
                            message=(
                                f"Tool `{tool.name}` parameter `{prop_name}` schema "
                                "is not an object."
                            ),
                            path=tool.path,
                            line=tool.line,
                            target=tool.name,
                            metadata={"detail_key": prop_name},
                        )
                    )
                    continue
                has_type = any(
                    key in prop_def
                    for key in ("type", "anyOf", "oneOf", "allOf", "$ref", "enum", "const")
                )
                if not has_type:
                    findings.append(
                        Finding(
                            rule_id="MCP_UNTYPED_SCHEMA",
                            severity=Severity.WARNING,
                            category="mcp",
                            message=(
                                f"Tool `{tool.name}` parameter `{prop_name}` lacks "
                                "an explicit type annotation."
                            ),
                            path=tool.path,
                            line=tool.line,
                            target=tool.name,
                            suggestion=(
                                f"Add a JSON Schema `type` or Python annotation "
                                f"for `{prop_name}`."
                            ),
                            metadata={"detail_key": prop_name},
                        )
                    )
                if "x-mcp-header" in prop_def:
                    hdr = prop_def["x-mcp-header"]
                    if not isinstance(hdr, str) or not hdr.strip():
                        findings.append(
                            Finding(
                                rule_id="MCP_INVALID_HEADER_HINT",
                                severity=Severity.ERROR,
                                category="mcp",
                                message=(
                                    f"Tool `{tool.name}` parameter `{prop_name}` has an "
                                    "empty or non-string `x-mcp-header` annotation."
                                ),
                                path=tool.path,
                                line=tool.line,
                                target=tool.name,
                                suggestion="Set `x-mcp-header` to a non-empty header suffix.",
                                metadata={"detail_key": prop_name},
                            )
                        )

    if tool.output_schema is not None and not isinstance(tool.output_schema, dict):
        findings.append(
            Finding(
                rule_id="MCP_INVALID_OUTPUT_SCHEMA",
                severity=Severity.ERROR,
                category="mcp",
                message=f"Tool `{tool.name}` has an invalid non-object `outputSchema`.",
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion="Omit `outputSchema` or provide a JSON Schema object.",
            )
        )

    read_only_hint = tool.annotations.get("readOnlyHint")
    destructive_hint = tool.annotations.get("destructiveHint")
    if read_only_hint is True and destructive_hint is True:
        findings.append(
            Finding(
                rule_id="MCP_CONFLICTING_ANNOTATIONS",
                severity=Severity.ERROR,
                category="mcp",
                message=(
                    f"Tool `{tool.name}` sets both `readOnlyHint: true` and "
                    "`destructiveHint: true`."
                ),
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion="Set `destructiveHint: false` for read-only tools.",
            )
        )
    elif read_only_hint is True and (
        _is_unambiguous_mutation_name(tool.name) or _has_mutating_description(tool.description)
    ):
        findings.append(
            Finding(
                rule_id="MCP_CONFLICTING_ANNOTATIONS",
                severity=Severity.ERROR,
                category="mcp",
                message=(
                    f"Tool `{tool.name}` sets `readOnlyHint: true` despite a mutating or "
                    "destructive name/description."
                ),
                path=tool.path,
                line=tool.line,
                target=tool.name,
                suggestion=(
                    "Set `readOnlyHint: false` on tools that create, modify, or delete state."
                ),
            )
        )

    desc_lower = tool.description.lower()
    if destructive_hint is True:
        is_risky = True
    elif destructive_hint is False or read_only_hint is True:
        is_risky = False
    else:
        is_risky = _is_risky_tool_name(tool.name) or _has_destructive_description(tool.description)
    if is_risky:
        has_guardrail = any(cue in desc_lower for cue in GUARDRAIL_CUES)
        has_confirm_param = False
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            prop_keys = {k.lower() for k in schema["properties"]}
            has_confirm_param = any(
                key in prop_keys
                for key in (
                    "confirm",
                    "confirmed",
                    "dry_run",
                    "dryrun",
                    "force_confirm",
                    "require_confirmation",
                    "approval",
                )
            )
        if not has_guardrail and not has_confirm_param:
            findings.append(
                Finding(
                    rule_id="MCP_RISKY_TOOL_NO_GUARDRAIL",
                    severity=Severity.ERROR,
                    category="mcp",
                    message=(
                        f"Potentially destructive tool `{tool.name}` has no confirmation or "
                        "dry-run guardrail in its description or schema."
                    ),
                    path=tool.path,
                    line=tool.line,
                    target=tool.name,
                    suggestion=(
                        "Document confirmation requirements and/or add "
                        "`dry_run` / `confirm` parameters."
                    ),
                )
            )


_SECRET_PREFIX_RE = re.compile(
    r"^(?:sk-|sk_live_|ghp_|gho_|github_pat_|xoxb-|xoxp-|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})"
)
_SENSITIVE_ENV_SEGMENTS = frozenset({"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "APIKEY"})
_PLACEHOLDER_MARKERS = (
    "your_",
    "your-",
    "placeholder",
    "example",
    "changeme",
    "xxx",
    "redacted",
    "dummy",
    "test",
    "fake",
)


def _is_placeholder_secret(val: str) -> bool:
    stripped = val.strip()
    if not stripped:
        return True
    if stripped.startswith(("$", "${", "<")) or stripped.endswith(">"):
        return True
    lower = stripped.lower()
    return any(marker in lower for marker in _PLACEHOLDER_MARKERS)


def _is_hardcoded_secret(env_key: str, env_val: str) -> bool:
    if _is_placeholder_secret(env_val):
        return False
    stripped = env_val.strip()
    if _SECRET_PREFIX_RE.match(stripped):
        return True
    segments = set(re.split(r"[^A-Z0-9]+", env_key.upper()))
    if (segments & _SENSITIVE_ENV_SEGMENTS) and len(stripped) >= 12:
        return True
    return False


_UVX_VALUE_FLAGS = frozenset(
    {
        "--from",
        "-p",
        "--package",
        "--python",
        "--with",
        "--with-requirements",
        "--with-editable",
        "--index-url",
        "--extra-index-url",
        "--index",
        "--default-index",
        "--find-links",
        "--cache-dir",
        "--config-file",
        "--directory",
        "--project",
        "--exclude-newer",
        "--resolution",
        "--prerelease",
        "--python-preference",
    }
)
_NPX_VALUE_FLAGS = frozenset(
    {
        "--package",
        "-p",
        "--registry",
        "--cache",
        "--userconfig",
        "--prefix",
        "--workspace",
        "-w",
        "-c",
        "--call",
    }
)
_HEADER_SECRET_SEGMENTS = frozenset(
    {"AUTHORIZATION", "API", "KEY", "TOKEN", "SECRET", "PASS", "PASSWORD", "AUTH"}
)
_AUTH_SCHEME_RE = re.compile(r"^(?:Bearer|Token|Basic)\s+", re.IGNORECASE)


def _runner_base_name(command: str) -> str:
    name = Path(command).name.lower()
    for ext in (".cmd", ".exe", ".bat"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _is_hardcoded_header_secret(header_key: str, header_val: str) -> bool:
    stripped = _AUTH_SCHEME_RE.sub("", header_val.strip()).strip()
    if _is_placeholder_secret(stripped):
        return False
    if _SECRET_PREFIX_RE.match(stripped):
        return True
    segments = set(re.split(r"[^A-Z0-9]+", header_key.upper()))
    if (segments & _HEADER_SECRET_SEGMENTS) and len(stripped) >= 12:
        return True
    return False


def _extract_runner_package(command: str, args: list[str]) -> str | None:
    cmd_base = _runner_base_name(command)
    if cmd_base not in ("npx", "uvx"):
        return None
    value_flags = _UVX_VALUE_FLAGS if cmd_base == "uvx" else _NPX_VALUE_FLAGS
    i = 0
    while i < len(args):
        tok = args[i].strip()
        if tok in ("--from", "-p", "--package") and i + 1 < len(args):
            return args[i + 1].strip()
        if tok.startswith(("--from=", "--package=")):
            return tok.split("=", 1)[1].strip()
        if tok == "--":
            return args[i + 1].strip() if i + 1 < len(args) else None
        if tok in value_flags and i + 1 < len(args):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _is_pinned_package(command: str, pkg: str) -> bool:
    cmd_base = _runner_base_name(command)
    if cmd_base == "uvx":
        return any(op in pkg for op in ("==", ">=", "<=", "~=", "@"))
    # npm: @scope/name@version has '@' after index 0; unscoped name@version has '@' > 0
    search_from = 1 if pkg.startswith("@") else 0
    if "@" not in pkg[search_from:]:
        return False
    ver = pkg.rsplit("@", 1)[1]
    return bool(ver and ver.lower() not in ("latest", "next", "canary"))


_JSONC_CONFIG_NAMES = frozenset({".mcp.json", "mcp.json", "settings.json", "mcp_config.json"})


def _audit_server_entry(
    srv: str,
    cfg: Any,
    rel_path: str,
    findings: list[Finding],
    *,
    detail_scope: str = "",
) -> None:
    key_prefix = f"{detail_scope}:" if detail_scope else ""
    if not isinstance(cfg, dict):
        findings.append(
            Finding(
                rule_id="MCP_CONFIG_INVALID_SERVER",
                severity=Severity.ERROR,
                category="mcp",
                message=f"MCP server entry `{srv}` must be a JSON object.",
                path=rel_path,
                target=srv,
                suggestion=(
                    "Configure `command` (stdio) or `url`/`serverUrl`/`httpUrl` (remote HTTP)."
                ),
                metadata={"detail_key": f"invalid:{key_prefix}{srv}"},
            )
        )
        return

    cmd = cfg.get("command")
    url = next(
        (
            cfg.get(k)
            for k in ("url", "serverUrl", "httpUrl")
            if isinstance(cfg.get(k), str) and str(cfg.get(k)).strip()
        ),
        None,
    )
    args = cfg.get("args")
    env = cfg.get("env")
    has_cmd = isinstance(cmd, str) and bool(cmd.strip())
    has_url = isinstance(url, str) and bool(url.strip())
    bad_args = args is not None and (
        not isinstance(args, list) or not all(isinstance(a, str) for a in args)
    )
    bad_env = env is not None and (
        not isinstance(env, dict)
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
    )
    if (not has_cmd and not has_url) or bad_args or bad_env:
        reasons: list[str] = []
        if not has_cmd and not has_url:
            reasons.append("missing non-empty `command` or `url`")
        if bad_args:
            reasons.append("`args` must be a list of strings")
        if bad_env:
            reasons.append("`env` must be a mapping of string keys to string values")
        findings.append(
            Finding(
                rule_id="MCP_CONFIG_INVALID_SERVER",
                severity=Severity.ERROR,
                category="mcp",
                message=f"MCP server entry `{srv}` is invalid ({'; '.join(reasons)}).",
                path=rel_path,
                target=srv,
                suggestion="Fix `command`/`url`, `args`, and `env` types in MCP server config.",
                metadata={"detail_key": f"invalid:{key_prefix}{srv}"},
            )
        )

    if isinstance(env, dict):
        for env_key, env_val in sorted(env.items()):
            if (
                isinstance(env_key, str)
                and isinstance(env_val, str)
                and _is_hardcoded_secret(env_key, env_val)
            ):
                findings.append(
                    Finding(
                        rule_id="MCP_CONFIG_HARDCODED_SECRET",
                        severity=Severity.ERROR,
                        category="security",
                        message=(
                            f"MCP server `{srv}` appears to hardcode a plaintext secret "
                            f"in env var `{env_key}`."
                        ),
                        path=rel_path,
                        target=srv,
                        suggestion=(
                            f"Replace the literal value with `${{{env_key}}}` or load "
                            "it from your secret manager."
                        ),
                        metadata={"detail_key": f"secret:{key_prefix}{srv}:{env_key}"},
                    )
                )

    for headers_field in ("headers", "http_headers"):
        headers_map = cfg.get(headers_field)
        if not isinstance(headers_map, dict):
            continue
        for h_key, h_val in sorted(headers_map.items()):
            if (
                isinstance(h_key, str)
                and isinstance(h_val, str)
                and _is_hardcoded_header_secret(h_key, h_val)
            ):
                findings.append(
                    Finding(
                        rule_id="MCP_CONFIG_HARDCODED_SECRET",
                        severity=Severity.ERROR,
                        category="security",
                        message=(
                            f"MCP server `{srv}` appears to hardcode a plaintext secret "
                            f"in `{headers_field}.{h_key}`."
                        ),
                        path=rel_path,
                        target=srv,
                        suggestion=(
                            "Replace the literal header value with an environment variable "
                            "reference or load it from your secret manager."
                        ),
                        metadata={"detail_key": f"secret:{key_prefix}{srv}:header:{h_key}"},
                    )
                )

    is_sse_type = str(cfg.get("type", "")).lower() == "sse"
    is_sse_url = False
    if has_url:
        parsed_url_path = urllib.parse.urlparse(str(url)).path
        is_sse_url = parsed_url_path.rstrip("/").lower().endswith("/sse")
    if is_sse_type or is_sse_url:
        findings.append(
            Finding(
                rule_id="MCP_CONFIG_DEPRECATED_SSE_URL",
                severity=Severity.WARNING,
                category="mcp",
                message=(
                    f"MCP server `{srv}` uses deprecated HTTP+SSE configuration; "
                    "prefer Streamable HTTP."
                ),
                path=rel_path,
                target=srv,
                suggestion="Migrate endpoint configuration to Streamable HTTP (`/mcp`).",
                metadata={"detail_key": f"sse:{key_prefix}{srv}"},
            )
        )

    if has_cmd and isinstance(args, list) and all(isinstance(a, str) for a in args):
        pkg = _extract_runner_package(str(cmd), args)
        if pkg and not _is_pinned_package(str(cmd), pkg):
            findings.append(
                Finding(
                    rule_id="MCP_CONFIG_UNPINNED_NPX",
                    severity=Severity.INFO,
                    category="security",
                    message=(
                        f"MCP server `{srv}` invokes `{Path(str(cmd)).name}` with "
                        f"unpinned package `{pkg}`."
                    ),
                    path=rel_path,
                    target=srv,
                    suggestion=(
                        "Pin an explicit version (e.g. `@scope/pkg@1.2.3` or `pkg==1.2.3`)."
                    ),
                    metadata={"detail_key": f"unpinned:{key_prefix}{srv}:{pkg}"},
                )
            )


def _looks_like_server_mapping(servers: dict[str, Any]) -> bool:
    if not servers:
        return False
    for val in servers.values():
        if isinstance(val, dict) and any(
            k in val for k in ("command", "url", "serverUrl", "httpUrl")
        ):
            return True
    return False


def _audit_mcp_servers_config(
    data: dict[str, Any], rel_path: str, findings: list[Finding]
) -> int:
    """Audit MCP client configs (`mcpServers`, VS Code `servers`, Claude `projects.*.mcpServers`).

    Returns the number of config blocks audited.
    """
    audited_blocks = 0

    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        audited_blocks += 1
        for server_name, cfg in sorted(servers.items(), key=lambda kv: str(kv[0])):
            _audit_server_entry(str(server_name), cfg, rel_path, findings)

    vscode_servers = data.get("servers")
    norm_rel = rel_path.replace("\\", "/").lower()
    is_vscode_path = norm_rel.endswith((".vscode/mcp.json", "mcp.json", "mcp_config.json"))
    if isinstance(vscode_servers, dict) and (
        is_vscode_path or _looks_like_server_mapping(vscode_servers)
    ):
        audited_blocks += 1
        for server_name, cfg in sorted(vscode_servers.items(), key=lambda kv: str(kv[0])):
            _audit_server_entry(
                str(server_name),
                cfg,
                rel_path,
                findings,
                detail_scope="servers",
            )

    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_cfg in sorted(projects.items(), key=lambda kv: str(kv[0])):
            if not isinstance(proj_cfg, dict):
                continue
            proj_servers = proj_cfg.get("mcpServers")
            if not isinstance(proj_servers, dict):
                continue
            audited_blocks += 1
            proj_hash = hashlib.sha256(str(proj_path).encode("utf-8")).hexdigest()[:8]
            for server_name, cfg in sorted(proj_servers.items(), key=lambda kv: str(kv[0])):
                _audit_server_entry(
                    str(server_name),
                    cfg,
                    rel_path,
                    findings,
                    detail_scope=f"proj:{proj_hash}",
                )

    return audited_blocks


def audit_toml_mcp_config(toml_path: Path, rel_path: str) -> tuple[list[Finding], int]:
    """Audit a Codex-style TOML MCP config file (`[mcp_servers.<name>]`)."""
    findings: list[Finding] = []
    try:
        if toml_path.stat().st_size > MAX_SOURCE_BYTES:
            return findings, 0
        raw_bytes = toml_path.read_bytes()
    except OSError:
        return findings, 0
    try:
        data = tomllib.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return findings, 0

    servers = data.get("mcp_servers")
    if not isinstance(servers, dict):
        return findings, 0
    for server_name, cfg in sorted(servers.items(), key=lambda kv: str(kv[0])):
        _audit_server_entry(str(server_name), cfg, rel_path, findings)
    return findings, 1


def _is_jsonc_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    return (
        name_lower in _JSONC_CONFIG_NAMES
        or "mcp" in name_lower
        or "claude" in name_lower
    )


def scan_mcp_tools_with_stats(
    target: Path,
    *,
    cross_server: bool = False,
    ignore_paths: list[str] | None = None,
) -> tuple[list[ToolSpec], list[Finding], int]:
    """Scan JSON tool manifests, mcpServers configs, and Python/TS/JS MCP definitions.

    Returns (tools, findings, configs_scanned).
    """
    tools: list[ToolSpec] = []
    findings: list[Finding] = []
    configs_scanned = 0

    for json_path in _iter_files(target, ".json"):
        rel_path = _display_path(json_path, target)
        rel_dirs = Path(rel_path).parts[:-1] if target.is_dir() else ()
        if target.is_dir() and (
            any(part in TEST_FIXTURE_DIRS for part in rel_dirs)
            or json_path.name.startswith("test_")
            or json_path.name.endswith((".test.json", ".snapshot.json"))
        ):
            continue
        if path_is_ignored(rel_path, ignore_paths):
            continue
        raw, read_err = _read_text_safe(json_path)
        if read_err is not None:
            if read_err.startswith("encoding:"):
                findings.append(
                    Finding(
                        rule_id="MCP_ENCODING",
                        severity=Severity.ERROR,
                        category="mcp",
                        message=f"JSON file is not valid UTF-8: {read_err[10:]}",
                        path=rel_path,
                    )
                )
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            parsed_jsonc = None
            if _is_jsonc_candidate(json_path):
                try:
                    parsed_jsonc = json.loads(_strip_jsonc(raw))
                except json.JSONDecodeError:
                    parsed_jsonc = None
            if parsed_jsonc is not None:
                data = parsed_jsonc
            else:
                if "tool" in json_path.name.lower() or "mcp" in json_path.name.lower():
                    findings.append(
                        Finding(
                            rule_id="MCP_INVALID_JSON",
                            severity=Severity.ERROR,
                            category="mcp",
                            message="Failed to parse MCP JSON file.",
                            path=rel_path,
                        )
                    )
                continue

        if isinstance(data, dict):
            audited_blocks = _audit_mcp_servers_config(data, rel_path, findings)
            if audited_blocks > 0:
                configs_scanned += 1

        if json_path.name == "server.json" and isinstance(data, dict):
            configs_scanned += 1
            srv_name = data.get("name")
            srv_ver = data.get("version")
            if not isinstance(srv_name, str) or not REVERSE_DNS_SERVER_RE.match(srv_name.strip()):
                findings.append(
                    Finding(
                        rule_id="MCP_INVALID_SERVER_MANIFEST",
                        severity=Severity.WARNING,
                        category="mcp",
                        message=(
                            "MCP Registry manifest `server.json` should declare a reverse-DNS "
                            "`name` (e.g. `io.github.org/server-name`)."
                        ),
                        path=rel_path,
                    )
                )
            raw_pkgs = data.get("packages")
            pkgs = raw_pkgs if isinstance(raw_pkgs, list) else []
            pkg_versions = [
                pkg.get("version")
                for pkg in pkgs
                if isinstance(pkg, dict)
                and isinstance(pkg.get("version"), str)
                and pkg.get("version").strip()
            ]
            has_version = (isinstance(srv_ver, str) and bool(srv_ver.strip())) or bool(pkg_versions)
            if not has_version:
                findings.append(
                    Finding(
                        rule_id="MCP_INVALID_SERVER_MANIFEST",
                        severity=Severity.INFO,
                        category="mcp",
                        message=(
                            "MCP Registry manifest `server.json` omits `version` "
                            "(expected top-level or inside `packages[]`)."
                        ),
                        path=rel_path,
                    )
                )

        for raw_tool in _extract_json_tools(data, json_path.name):
            name = raw_tool.get("name")
            title = raw_tool.get("title")
            desc = raw_tool.get("description")
            schema = raw_tool.get("inputSchema", raw_tool.get("input_schema"))
            annotations = raw_tool.get("annotations")
            has_output_schema = "outputSchema" in raw_tool or "output_schema" in raw_tool
            output_schema = raw_tool.get("outputSchema", raw_tool.get("output_schema"))
            if has_output_schema and output_schema is None:
                findings.append(
                    Finding(
                        rule_id="MCP_INVALID_OUTPUT_SCHEMA",
                        severity=Severity.ERROR,
                        category="mcp",
                        message=(
                            f"Tool `{name}` declares `outputSchema: null` "
                            "(omit it when unused per MCP 2026-07-28)."
                        ),
                        path=rel_path,
                        target=name.strip() if isinstance(name, str) else None,
                    )
                )
            tools.append(
                ToolSpec(
                    name=name.strip() if isinstance(name, str) else "",
                    description=desc.strip() if isinstance(desc, str) else "",
                    input_schema=schema if isinstance(schema, dict) else None,
                    path=rel_path,
                    source="json",
                    annotations=annotations if isinstance(annotations, dict) else {},
                    title=title.strip() if isinstance(title, str) else None,
                    output_schema=output_schema if has_output_schema else None,
                )
            )

    for py_path in _iter_files(target, ".py"):
        rel_path = _display_path(py_path, target)
        rel_dirs = Path(rel_path).parts[:-1] if target.is_dir() else ()
        if target.is_dir() and (
            any(part in TEST_FIXTURE_DIRS for part in rel_dirs)
            or py_path.name.startswith("test_")
        ):
            continue
        if path_is_ignored(rel_path, ignore_paths):
            continue
        raw, read_err = _read_text_safe(py_path)
        if read_err is not None:
            if read_err.startswith("encoding:"):
                findings.append(
                    Finding(
                        rule_id="MCP_ENCODING",
                        severity=Severity.ERROR,
                        category="mcp",
                        message=f"Python file is not valid UTF-8: {read_err[10:]}",
                        path=rel_path,
                    )
                )
            continue
        raw_lower = raw.lower()
        if "tool" not in raw_lower and "sse" not in raw_lower:
            continue
        try:
            tree = ast.parse(raw, filename=rel_path)
        except SyntaxError:
            continue
        sse_line = _find_python_sse_line(tree)
        if sse_line is not None:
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
                    suggestion="Migrate from SSE transport to stateless Streamable HTTP.",
                )
            )
        if "tool" in raw_lower:
            tools.extend(_python_tools_from_ast(tree, rel_path, raw_lower=raw_lower))

    ts_tools, ts_findings = scan_ts_js_mcp_files(target, ignore_paths=ignore_paths)
    tools.extend(ts_tools)
    findings.extend(ts_findings)

    for toml_path in _iter_files(target, ".toml"):
        if not target.is_file() and toml_path.name.lower() != "config.toml":
            continue
        rel_path = _display_path(toml_path, target)
        rel_dirs = Path(rel_path).parts[:-1] if target.is_dir() else ()
        if target.is_dir() and any(part in TEST_FIXTURE_DIRS for part in rel_dirs):
            continue
        if path_is_ignored(rel_path, ignore_paths):
            continue
        toml_findings, toml_configs = audit_toml_mcp_config(toml_path, rel_path)
        findings.extend(toml_findings)
        configs_scanned += toml_configs

    seen_names: dict[tuple[str, str, str], str] = {}
    prefix_counts: Counter[tuple[str, str]] = Counter()
    for tool in tools:
        tool.scope = resolve_server_scope(tool.path, target, kind="tool")
        _audit_single_tool(tool, findings)
        if tool.name:
            dedup_scope = "." if cross_server else tool.scope
            key = (dedup_scope, tool.name, tool.version or "")
            if key in seen_names:
                findings.append(
                    Finding(
                        rule_id="MCP_DUPLICATE_TOOL_NAME",
                        severity=Severity.ERROR,
                        category="mcp",
                        message=(
                            f"Duplicate MCP tool name `{tool.name}` "
                            f"(also declared in {seen_names[key]})."
                        ),
                        path=tool.path,
                        line=tool.line,
                        target=tool.name,
                        suggestion=(
                            "Rename or namespace duplicate tools to prevent collisions."
                        ),
                    )
                )
            else:
                seen_names[key] = tool.path
            if "_" in tool.name:
                prefix_counts[(dedup_scope, tool.name.split("_", 1)[0])] += 1

    for (scope_key, prefix), count in sorted(prefix_counts.items()):
        if count >= 4:
            findings.append(
                Finding(
                    rule_id="MCP_PREFIX_CROWDING",
                    severity=Severity.INFO,
                    category="mcp",
                    message=(
                        f"{count} tools share the `{prefix}_*` prefix; "
                        "verify descriptions disambiguate clearly."
                    ),
                    path=_display_path(target, target) if target.is_file() else scope_key,
                    target=f"{prefix}_*",
                    suggestion=(
                        f"Add explicit scope/boundary wording to distinguish `{prefix}_*` tools."
                    ),
                )
            )

    return tools, findings, configs_scanned


def scan_mcp_tools(
    target: Path,
    *,
    cross_server: bool = False,
    ignore_paths: list[str] | None = None,
) -> tuple[list[ToolSpec], list[Finding]]:
    """Scan JSON tool manifests, mcpServers configs, and Python/TS/JS MCP definitions."""
    tools, findings, _ = scan_mcp_tools_with_stats(
        target,
        cross_server=cross_server,
        ignore_paths=ignore_paths,
    )
    return tools, findings
