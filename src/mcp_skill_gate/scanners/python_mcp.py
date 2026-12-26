"""Static AST scanner for Python MCP servers (@mcp.tool, add_tool, types.Tool)."""

from __future__ import annotations

import ast
import math
from pathlib import Path
from typing import Any

from mcp_skill_gate.config import path_is_ignored
from mcp_skill_gate.models import Finding, Severity, ToolSpec
from mcp_skill_gate.scanners.base import (
    ANNOTATION_HINT_ALIASES,
    TEST_FIXTURE_DIRS,
    ScanResult,
    display_path,
    is_test_relative_path,
    iter_source_files,
    read_text_safe,
)

_ARRAY_TYPE_NAMES = frozenset(
    {"list", "List", "Sequence", "Iterable", "set", "Set", "frozenset", "tuple", "Tuple"}
)
_OBJECT_TYPE_NAMES = frozenset({"dict", "Dict", "Mapping", "MutableMapping"})
_TYPE_WRAPPER_NAMES = frozenset({"Annotated", "Optional", "Union", "Literal"})
_BUILTIN_TYPE_NAMES = (
    frozenset({"str", "int", "float", "bool", "Any", "object", "Context"})
    | _ARRAY_TYPE_NAMES
    | _OBJECT_TYPE_NAMES
)
_NON_MCP_TOOL_PACKAGES = frozenset({"langchain", "langchain_core", "crewai", "pydantic_ai"})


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
                and k_node.value in ANNOTATION_HINT_ALIASES
                and isinstance(v_node, ast.Constant)
                and isinstance(v_node.value, bool)
            ):
                out[ANNOTATION_HINT_ALIASES[k_node.value]] = v_node.value
    elif isinstance(expr, ast.Call):
        for kw in expr.keywords:
            if (
                kw.arg in ANNOTATION_HINT_ALIASES
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, bool)
            ):
                out[ANNOTATION_HINT_ALIASES[kw.arg]] = kw.value.value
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


def _outer_type_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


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
        ) or _extract_annotated_description(annotation.right, str_consts, type_aliases, _depth + 1)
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


def _python_tools_from_ast(tree: ast.AST, rel_path: str, *, raw_lower: str = "") -> list[ToolSpec]:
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


class PythonMCPScanner:
    """AST scanner for Python MCP servers."""

    name = "python"

    def scan(
        self,
        target: Path,
        *,
        ignore_paths: list[str] | None = None,
    ) -> ScanResult:
        tools: list[ToolSpec] = []
        findings: list[Finding] = []
        for py_path in iter_source_files(target, ".py"):
            rel_path = display_path(py_path, target)
            if target.is_dir() and (
                is_test_relative_path(rel_path, TEST_FIXTURE_DIRS)
                or py_path.name.startswith("test_")
            ):
                continue
            if path_is_ignored(rel_path, ignore_paths):
                continue
            raw, read_err = read_text_safe(py_path)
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
            assert raw is not None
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
        return ScanResult(tools=tools, findings=findings)
