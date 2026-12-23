"""Layer 0 static scanner for MCP tool schemas (JSON definitions & Python @mcp.tool)."""

from __future__ import annotations

import ast
import json
import os
import re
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

_ANNOTATION_HINT_KEYS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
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
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        base = Path(dirpath)
        for fname in sorted(filenames):
            if fname.endswith(suffix):
                files.append(base / fname)
    return files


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
        return raw_bytes.decode("utf-8"), None
    except UnicodeDecodeError as exc:
        return None, f"encoding: {exc}"


def _looks_like_tool_dict(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    return "name" in obj and (
        "inputSchema" in obj or "input_schema" in obj or "description" in obj
    )


def _extract_json_tools(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        return [item for item in data["tools"] if isinstance(item, dict)]
    if isinstance(data, list) and data and all(_looks_like_tool_dict(item) for item in data):
        return data
    return []


def _is_mcp_tool_decorator(decorator: ast.expr) -> bool:
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    if isinstance(target, ast.Attribute):
        return target.attr == "tool"
    if isinstance(target, ast.Name):
        return target.id == "tool"
    return False


def _decorator_kwarg_str(decorator: ast.expr, key: str) -> str | None:
    if not isinstance(decorator, ast.Call):
        return None
    for kw in decorator.keywords:
        if kw.arg == key and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


def _extract_annotations_from_expr(expr: ast.expr | None) -> dict[str, Any]:
    """Extract boolean MCP annotation hints from a dict literal or ToolAnnotations(...) call."""
    if expr is None:
        return {}
    out: dict[str, Any] = {}
    if isinstance(expr, ast.Dict):
        for k_node, v_node in zip(expr.keys, expr.values, strict=False):
            if (
                isinstance(k_node, ast.Constant)
                and isinstance(k_node.value, str)
                and k_node.value in _ANNOTATION_HINT_KEYS
                and isinstance(v_node, ast.Constant)
                and isinstance(v_node.value, bool)
            ):
                out[k_node.value] = v_node.value
    elif isinstance(expr, ast.Call):
        for kw in expr.keywords:
            if (
                kw.arg in _ANNOTATION_HINT_KEYS
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, bool)
            ):
                out[kw.arg] = kw.value.value
    return out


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


def _annotation_to_json_type(node: ast.expr | None) -> str | None:
    """Map a Python AST type annotation node to a JSON Schema type name (or None if untyped)."""
    if node is None:
        return None

    # Forward-reference string annotation (e.g. "list[str]")
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            parsed = ast.parse(node.value, mode="eval").body
        except SyntaxError:
            return None
        return _annotation_to_json_type(parsed)

    if _is_none_node(node):
        return None

    # PEP 604 union syntax: X | Y
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = None if _is_none_node(node.left) else node.left
        right = None if _is_none_node(node.right) else node.right
        if left is not None:
            return _annotation_to_json_type(left)
        return _annotation_to_json_type(right)

    if isinstance(node, ast.Subscript):
        outer = _outer_type_name(node.value)
        if outer in ("Optional", "Annotated"):
            inner = (
                node.slice.elts[0]
                if isinstance(node.slice, ast.Tuple) and node.slice.elts
                else node.slice
            )
            return _annotation_to_json_type(inner)
        if outer == "Union":
            elts = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            for elt in elts:
                if not _is_none_node(elt):
                    return _annotation_to_json_type(elt)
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


def _is_context_annotation(annotation: ast.expr | None) -> bool:
    """Return True if annotation represents an injected MCP Context parameter."""
    if annotation is None:
        return False
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        try:
            annotation = ast.parse(annotation.value, mode="eval").body
        except SyntaxError:
            return False
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _is_context_annotation(annotation.left) or _is_context_annotation(annotation.right)
    if isinstance(annotation, ast.Subscript):
        outer = _outer_type_name(annotation.value)
        if outer in ("Optional", "Annotated"):
            inner = (
                annotation.slice.elts[0]
                if isinstance(annotation.slice, ast.Tuple) and annotation.slice.elts
                else annotation.slice
            )
            return _is_context_annotation(inner)
        return outer == "Context"
    return _outer_type_name(annotation) == "Context"


def _is_risky_tool_name(name: str) -> bool:
    spaced = _CAMEL_SPLIT_RE.sub(r"\1_\2", name)
    tokens = [tok for tok in _TOKEN_SPLIT_RE.split(spaced.lower()) if tok]
    if any(tok in RISKY_NAME_TOKENS for tok in tokens):
        return True
    bigrams = {f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)}
    return bool(bigrams & RISKY_NAME_PHRASES)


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


def _literal_dict(expr: ast.expr | None) -> dict[str, Any] | None:
    if expr is None:
        return None
    try:
        val = ast.literal_eval(expr)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None
    return val if isinstance(val, dict) else None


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


def _python_tools_from_ast(tree: ast.AST, rel_path: str) -> list[ToolSpec]:
    tools: list[ToolSpec] = []
    const_dicts = _collect_const_dicts(tree)

    def _resolve_dict(expr: ast.expr | None) -> dict[str, Any] | None:
        if expr is None:
            return None
        if isinstance(expr, ast.Name) and expr.id in const_dicts:
            return const_dicts[expr.id]
        return _literal_dict(expr)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            matched_dec = next((d for d in node.decorator_list if _is_mcp_tool_decorator(d)), None)
            if matched_dec is None:
                continue

            tool_name = _decorator_kwarg_str(matched_dec, "name") or node.name
            tool_title = _decorator_kwarg_str(matched_dec, "title")
            tool_version = _decorator_kwarg_str(matched_dec, "version")
            description = _decorator_kwarg_str(matched_dec, "description") or (
                ast.get_docstring(node) or ""
            )

            tool_annotations: dict[str, Any] = {}
            if isinstance(matched_dec, ast.Call):
                for kw in matched_dec.keywords:
                    if kw.arg == "annotations":
                        tool_annotations = _extract_annotations_from_expr(kw.value)
                        break

            properties: dict[str, Any] = {}
            required: list[str] = []

            positional = list(node.args.posonlyargs) + list(node.args.args)
            defaults_offset = len(positional) - len(node.args.defaults)
            param_specs: list[tuple[ast.arg, bool]] = [
                (arg, idx < defaults_offset) for idx, arg in enumerate(positional)
            ]
            for kw_arg, kw_default in zip(
                node.args.kwonlyargs, node.args.kw_defaults, strict=False
            ):
                param_specs.append((kw_arg, kw_default is None))

            for arg, is_required in param_specs:
                if arg.arg in {"self", "cls", "ctx", "context"} or _is_context_annotation(
                    arg.annotation
                ):
                    continue
                prop: dict[str, Any] = {}
                if arg.annotation is not None:
                    prop["pythonType"] = ast.unparse(arg.annotation)
                    mapped = _annotation_to_json_type(arg.annotation)
                    if mapped is not None:
                        prop["type"] = mapped
                properties[arg.arg] = prop
                if is_required:
                    required.append(arg.arg)

            schema: dict[str, Any] = {
                "type": "object",
                "properties": properties,
                "required": required,
            }
            tools.append(
                ToolSpec(
                    name=tool_name.strip(),
                    description=description.strip(),
                    input_schema=schema,
                    path=rel_path,
                    line=node.lineno,
                    source="python",
                    annotations=tool_annotations,
                    title=tool_title.strip() if tool_title else None,
                    version=tool_version.strip() if tool_version else None,
                )
            )
        elif isinstance(node, ast.Call):
            # Support low-level official SDK types.Tool(name=..., description=..., inputSchema=...)
            func = node.func
            is_tool_ctor = (isinstance(func, ast.Name) and func.id == "Tool") or (
                isinstance(func, ast.Attribute) and func.attr == "Tool"
            )
            if not is_tool_ctor:
                continue
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            name_node = kw_map.get("name")
            if not (isinstance(name_node, ast.Constant) and isinstance(name_node.value, str)):
                continue
            if (
                "description" not in kw_map
                and "inputSchema" not in kw_map
                and "input_schema" not in kw_map
            ):
                continue
            desc_node = kw_map.get("description")
            desc_val = (
                desc_node.value
                if isinstance(desc_node, ast.Constant) and isinstance(desc_node.value, str)
                else ""
            )
            title_node = kw_map.get("title")
            title_val = (
                title_node.value
                if isinstance(title_node, ast.Constant) and isinstance(title_node.value, str)
                else None
            )
            schema_node = kw_map.get("inputSchema", kw_map.get("input_schema"))
            schema_dict = _resolve_dict(schema_node)
            ann_dict = _extract_annotations_from_expr(kw_map.get("annotations"))
            out_node = kw_map.get("outputSchema", kw_map.get("output_schema"))
            output_schema: Any = None
            if out_node is not None:
                if isinstance(out_node, ast.Constant) and out_node.value is None:
                    output_schema = "null"
                else:
                    output_schema = _resolve_dict(out_node)
            tools.append(
                ToolSpec(
                    name=name_node.value.strip(),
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
            # for zero-argument tools; do not flag that as loose.
            if schema.get("additionalProperties") is not False:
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
                    key in prop_def for key in ("type", "anyOf", "oneOf", "$ref", "enum")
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

    if (
        tool.annotations.get("readOnlyHint") is True
        and tool.annotations.get("destructiveHint") is True
    ):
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

    desc_lower = tool.description.lower()
    is_risky = _is_risky_tool_name(tool.name) or bool(
        tool.annotations.get("destructiveHint") is True
    )
    if is_risky:
        has_guardrail = any(cue in desc_lower for cue in GUARDRAIL_CUES)
        has_confirm_param = False
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            prop_keys = {k.lower() for k in schema["properties"]}
            has_confirm_param = any(
                key in prop_keys for key in ("confirm", "dry_run", "dryrun", "force_confirm")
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


def _extract_runner_package(command: str, args: list[str]) -> str | None:
    cmd_name = Path(command).name.lower()
    if cmd_name not in ("npx", "uvx"):
        return None
    i = 0
    while i < len(args):
        tok = args[i].strip()
        if tok in ("--from", "-p", "--package") and i + 1 < len(args):
            return args[i + 1].strip()
        if tok.startswith(("--from=", "--package=")):
            return tok.split("=", 1)[1].strip()
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _is_pinned_package(command: str, pkg: str) -> bool:
    cmd_name = Path(command).name.lower()
    if cmd_name == "uvx":
        return any(op in pkg for op in ("==", ">=", "<=", "~=", "@"))
    # npm: @scope/name@version has '@' after index 0; unscoped name@version has '@' > 0
    search_from = 1 if pkg.startswith("@") else 0
    if "@" not in pkg[search_from:]:
        return False
    ver = pkg.rsplit("@", 1)[1]
    return bool(ver and ver.lower() not in ("latest", "next", "canary"))


def _audit_mcp_servers_config(
    data: dict[str, Any], rel_path: str, findings: list[Finding]
) -> None:
    """Audit client MCP config files containing a top-level `mcpServers` mapping."""
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return

    for server_name, cfg in sorted(servers.items(), key=lambda kv: str(kv[0])):
        srv = str(server_name)
        if not isinstance(cfg, dict):
            findings.append(
                Finding(
                    rule_id="MCP_CONFIG_INVALID_SERVER",
                    severity=Severity.ERROR,
                    category="mcp",
                    message=f"MCP server entry `{srv}` must be a JSON object.",
                    path=rel_path,
                    target=srv,
                    suggestion="Configure `command` (stdio) or `url` (remote HTTP).",
                    metadata={"detail_key": f"invalid:{srv}"},
                )
            )
            continue

        cmd = cfg.get("command")
        url = cfg.get("url")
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
                    suggestion="Fix `command`/`url`, `args`, and `env` types in `mcpServers`.",
                    metadata={"detail_key": f"invalid:{srv}"},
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
                            metadata={"detail_key": f"secret:{srv}:{env_key}"},
                        )
                    )

        is_sse_type = str(cfg.get("type", "")).lower() == "sse"
        is_sse_url = has_url and str(url).rstrip("/").lower().endswith("/sse")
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
                    metadata={"detail_key": f"sse:{srv}"},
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
                        metadata={"detail_key": f"unpinned:{srv}:{pkg}"},
                    )
                )


def scan_mcp_tools(
    target: Path,
    *,
    cross_server: bool = False,
    ignore_paths: list[str] | None = None,
) -> tuple[list[ToolSpec], list[Finding]]:
    """Scan JSON tool manifests, mcpServers configs, and Python/TS/JS MCP definitions."""
    tools: list[ToolSpec] = []
    findings: list[Finding] = []

    for json_path in _iter_files(target, ".json"):
        if target.is_dir() and (
            any(part in TEST_FIXTURE_DIRS for part in json_path.parts)
            or json_path.name.startswith("test_")
            or json_path.name.endswith((".test.json", ".snapshot.json"))
        ):
            continue
        rel_path = _display_path(json_path, target)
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

        if isinstance(data, dict) and isinstance(data.get("mcpServers"), dict):
            _audit_mcp_servers_config(data, rel_path, findings)

        if json_path.name == "server.json" and isinstance(data, dict):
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
            pkg_versions = [
                pkg.get("version")
                for pkg in (data.get("packages") or [])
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

        for raw_tool in _extract_json_tools(data):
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
        if target.is_dir() and (
            any(part in TEST_FIXTURE_DIRS for part in py_path.parts)
            or py_path.name.startswith("test_")
        ):
            continue
        rel_path = _display_path(py_path, target)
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
            tools.extend(_python_tools_from_ast(tree, rel_path))

    ts_tools, ts_findings = scan_ts_js_mcp_files(target, ignore_paths=ignore_paths)
    tools.extend(ts_tools)
    findings.extend(ts_findings)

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

    return tools, findings
