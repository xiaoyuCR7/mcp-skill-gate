"""Layer 0 static scanner for MCP tool schemas (JSON definitions & Python @mcp.tool)."""

from __future__ import annotations

import ast
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from skill_eval_gate.models import Finding, Severity, ToolSpec

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".pytest_cache",
    ".ruff_cache",
}
VALID_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*$")

MIN_TOOL_DESCRIPTION_CHARS = 20

RISKY_NAME_TOKENS = (
    "delete",
    "remove",
    "drop",
    "destroy",
    "purge",
    "wipe",
    "truncate",
    "exec",
    "shell",
    "bash",
    "eval",
    "write_file",
    "overwrite",
    "send_email",
    "transfer",
    "refund",
)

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
    for path in sorted(root.rglob(f"*{suffix}")):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        files.append(path)
    return files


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


def _python_tools_from_ast(tree: ast.AST, rel_path: str) -> list[ToolSpec]:
    tools: list[ToolSpec] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        matched_dec = next((d for d in node.decorator_list if _is_mcp_tool_decorator(d)), None)
        if matched_dec is None:
            continue

        tool_name = _decorator_kwarg_str(matched_dec, "name") or node.name
        description = _decorator_kwarg_str(matched_dec, "description") or (
            ast.get_docstring(node) or ""
        )

        properties: dict[str, Any] = {}
        required: list[str] = []
        args_list = list(node.args.args)
        defaults_offset = len(args_list) - len(node.args.defaults)
        for idx, arg in enumerate(args_list):
            if arg.arg in {"self", "cls", "ctx", "context"}:
                continue
            prop: dict[str, Any] = {}
            if arg.annotation is not None:
                ann_text = ast.unparse(arg.annotation)
                prop["pythonType"] = ann_text
                if "str" in ann_text:
                    prop["type"] = "string"
                elif "int" in ann_text:
                    prop["type"] = "integer"
                elif "float" in ann_text:
                    prop["type"] = "number"
                elif "bool" in ann_text:
                    prop["type"] = "boolean"
                elif "list" in ann_text or "List" in ann_text:
                    prop["type"] = "array"
                elif "dict" in ann_text or "Dict" in ann_text:
                    prop["type"] = "object"
                elif "Any" not in ann_text:
                    prop["type"] = "string"
            properties[arg.arg] = prop
            if idx < defaults_offset:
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
                        )
                    )

    name_lower = tool.name.lower()
    desc_lower = tool.description.lower()
    is_risky = any(token in name_lower for token in RISKY_NAME_TOKENS) or bool(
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


def scan_mcp_tools(target: Path) -> tuple[list[ToolSpec], list[Finding]]:
    """Scan JSON tool manifests and Python @mcp.tool definitions under target."""
    tools: list[ToolSpec] = []
    findings: list[Finding] = []

    for json_path in _iter_files(target, ".json"):
        rel_path = _display_path(json_path, target)
        try:
            raw = json_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            findings.append(
                Finding(
                    rule_id="MCP_ENCODING",
                    severity=Severity.ERROR,
                    category="mcp",
                    message=f"JSON file is not valid UTF-8: {exc}",
                    path=rel_path,
                )
            )
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            # Skip non-JSON or unrelated malformed files? Report only if likely tool manifest.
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

        for raw_tool in _extract_json_tools(data):
            name = raw_tool.get("name")
            desc = raw_tool.get("description")
            schema = raw_tool.get("inputSchema", raw_tool.get("input_schema"))
            annotations = raw_tool.get("annotations")
            tools.append(
                ToolSpec(
                    name=name.strip() if isinstance(name, str) else "",
                    description=desc.strip() if isinstance(desc, str) else "",
                    input_schema=schema if isinstance(schema, dict) else None,
                    path=rel_path,
                    source="json",
                    annotations=annotations if isinstance(annotations, dict) else {},
                )
            )

    for py_path in _iter_files(target, ".py"):
        # Avoid flagging test files unless target itself is a single Python file.
        if target.is_dir() and ("tests" in py_path.parts or py_path.name.startswith("test_")):
            continue
        rel_path = _display_path(py_path, target)
        try:
            raw = py_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            findings.append(
                Finding(
                    rule_id="MCP_ENCODING",
                    severity=Severity.ERROR,
                    category="mcp",
                    message=f"Python file is not valid UTF-8: {exc}",
                    path=rel_path,
                )
            )
            continue
        if "tool" not in raw:
            continue
        try:
            tree = ast.parse(raw, filename=rel_path)
        except SyntaxError:
            continue
        tools.extend(_python_tools_from_ast(tree, rel_path))

    seen_names: dict[str, str] = {}
    prefix_counts: Counter[str] = Counter()
    for tool in tools:
        _audit_single_tool(tool, findings)
        if tool.name:
            if tool.name in seen_names:
                findings.append(
                    Finding(
                        rule_id="MCP_DUPLICATE_TOOL_NAME",
                        severity=Severity.ERROR,
                        category="mcp",
                        message=(
                            f"Duplicate MCP tool name `{tool.name}` "
                            f"(also declared in {seen_names[tool.name]})."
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
                seen_names[tool.name] = tool.path
            if "_" in tool.name:
                prefix_counts[tool.name.split("_", 1)[0]] += 1

    for prefix, count in sorted(prefix_counts.items()):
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
                    path=_display_path(target, target) if target.is_file() else ".",
                    target=f"{prefix}_*",
                )
            )

    return tools, findings
