"""Lightweight, Pydantic-free YAML eval suite loader and validator."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ARG_MATCHER_OPS = frozenset({"eq", "contains", "regex", "in", "exists", "subset"})
_ALLOWED_SUITE_KEYS = frozenset({"version", "name", "skills_dir", "tools_file", "cases"})
_ALLOWED_CASE_KEYS = frozenset(
    {
        "id",
        "prompt",
        "expected_skill",
        "expected_tools",
        "forbidden_tools",
        "arg_checks",
        "negative",
        "max_steps",
        "max_cost_usd",
        "tags",
    }
)


class SpecValidationError(ValueError):
    """Raised when an eval suite YAML file fails schema validation."""


@dataclass(slots=True)
class EvalCase:
    """Single trigger, tool-selection, argument, or budget evaluation case."""

    id: str
    prompt: str
    expected_skill: str | None = None
    expected_tools: list[str] = field(default_factory=list)
    forbidden_tools: list[str] = field(default_factory=list)
    arg_checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    negative: bool = False
    max_steps: int | None = None
    max_cost_usd: float | None = None
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "prompt": self.prompt,
            "expected_skill": self.expected_skill,
            "expected_tools": list(self.expected_tools),
            "forbidden_tools": list(self.forbidden_tools),
            "arg_checks": dict(self.arg_checks),
            "negative": self.negative,
        }
        if self.max_steps is not None:
            payload["max_steps"] = self.max_steps
        if self.max_cost_usd is not None:
            payload["max_cost_usd"] = self.max_cost_usd
        if self.tags:
            payload["tags"] = list(self.tags)
        return payload


@dataclass(slots=True)
class EvalSuite:
    """Validated YAML evaluation suite definition."""

    name: str
    skills_dir: str | None = None
    tools_file: str | None = None
    cases: list[EvalCase] = field(default_factory=list)
    version: str = "1"
    source_path: str | None = None

    def resolve_path(self, raw: str | None) -> Path | None:
        """Resolve a suite-relative path against the YAML file's directory."""
        if not raw:
            return None
        candidate = Path(raw)
        try:
            if candidate.is_absolute() or not self.source_path:
                return candidate.resolve()
            return (Path(self.source_path).resolve().parent / candidate).resolve()
        except (OSError, RuntimeError) as exc:
            raise SpecValidationError(
                f"Cannot resolve eval suite path '{raw}' (possible circular symlink): {exc}"
            ) from exc

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "name": self.name,
            "skills_dir": self.skills_dir,
            "tools_file": self.tools_file,
            "cases": [case.to_dict() for case in self.cases],
        }


def _expect_str_list(value: Any, field_name: str, case_id: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise SpecValidationError(
            f"Case '{case_id}': field '{field_name}' must be a list of strings."
        )
    return [item.strip() for item in value if item.strip()]


def _validate_arg_matcher(case_id: str, tool_name: str, key: str, value: Any) -> None:
    if not isinstance(value, dict) or not value:
        return
    if not set(value).issubset(ARG_MATCHER_OPS):
        return
    if "regex" in value:
        pattern = value["regex"]
        if not isinstance(pattern, str):
            raise SpecValidationError(
                f"Case '{case_id}': arg_checks.{tool_name}.{key}.regex must be a string."
            )
        try:
            re.compile(pattern)
        except re.error as exc:
            raise SpecValidationError(
                f"Case '{case_id}': invalid regex in arg_checks.{tool_name}.{key}: {exc}"
            ) from exc
    if "in" in value and not isinstance(value["in"], list):
        raise SpecValidationError(
            f"Case '{case_id}': arg_checks.{tool_name}.{key}.in must be a list."
        )
    if "exists" in value and not isinstance(value["exists"], bool):
        raise SpecValidationError(
            f"Case '{case_id}': arg_checks.{tool_name}.{key}.exists must be a boolean."
        )
    if "subset" in value:
        if not isinstance(value["subset"], dict):
            raise SpecValidationError(
                f"Case '{case_id}': arg_checks.{tool_name}.{key}.subset must be a mapping."
            )
        for sub_key, sub_val in value["subset"].items():
            _validate_arg_matcher(case_id, tool_name, f"{key}.{sub_key}", sub_val)


def _validate_case(raw: Any, index: int) -> EvalCase:
    if not isinstance(raw, dict):
        raise SpecValidationError(f"Case at index {index} must be a mapping.")

    unknown_case_keys = sorted(k for k in raw if k not in _ALLOWED_CASE_KEYS)
    if unknown_case_keys:
        allowed = ", ".join(sorted(_ALLOWED_CASE_KEYS))
        raise SpecValidationError(
            f"Case at index {index} has unknown key(s): {', '.join(unknown_case_keys)}. "
            f"Allowed keys: {allowed}."
        )

    case_id = raw.get("id")
    if not isinstance(case_id, str) or not case_id.strip():
        raise SpecValidationError(f"Case at index {index} is missing a non-empty string 'id'.")
    case_id = case_id.strip()

    prompt = raw.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        raise SpecValidationError(f"Case '{case_id}' is missing a non-empty string 'prompt'.")

    expected_skill = raw.get("expected_skill")
    if expected_skill is not None and (
        not isinstance(expected_skill, str) or not expected_skill.strip()
    ):
        raise SpecValidationError(
            f"Case '{case_id}': 'expected_skill' must be a non-empty string or null."
        )
    if isinstance(expected_skill, str):
        expected_skill = expected_skill.strip()

    expected_tools = _expect_str_list(raw.get("expected_tools"), "expected_tools", case_id)
    forbidden_tools = _expect_str_list(raw.get("forbidden_tools"), "forbidden_tools", case_id)
    tags = _expect_str_list(raw.get("tags"), "tags", case_id)

    overlap = sorted(set(expected_tools) & set(forbidden_tools))
    if overlap:
        raise SpecValidationError(
            f"Case '{case_id}': tool(s) cannot be both expected and forbidden: "
            f"{', '.join(overlap)}."
        )

    arg_checks_raw = raw.get("arg_checks")
    arg_checks: dict[str, dict[str, Any]] = {}
    if arg_checks_raw is not None:
        if not isinstance(arg_checks_raw, dict):
            raise SpecValidationError(
                f"Case '{case_id}': 'arg_checks' must be a mapping of tool_name -> {{arg: value}}."
            )
        for tool_name, checks in arg_checks_raw.items():
            if (
                not isinstance(tool_name, str)
                or not tool_name.strip()
                or not isinstance(checks, dict)
            ):
                raise SpecValidationError(
                    f"Case '{case_id}': 'arg_checks' entries must map non-empty tool names "
                    "to mappings."
                )
            for arg_key, arg_val in checks.items():
                _validate_arg_matcher(case_id, tool_name, str(arg_key), arg_val)
            arg_checks[tool_name] = dict(checks)

    negative = raw.get("negative", False)
    if not isinstance(negative, bool):
        raise SpecValidationError(f"Case '{case_id}': 'negative' must be a boolean.")

    if negative and (expected_skill is not None or expected_tools or arg_checks):
        raise SpecValidationError(
            f"Case '{case_id}': negative distractor cases cannot set "
            "'expected_skill', 'expected_tools', or 'arg_checks'."
        )

    max_steps = raw.get("max_steps")
    if max_steps is not None:
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 1:
            raise SpecValidationError(
                f"Case '{case_id}': 'max_steps' must be a positive integer."
            )

    max_cost_usd = raw.get("max_cost_usd")
    if max_cost_usd is not None:
        if (
            isinstance(max_cost_usd, bool)
            or not isinstance(max_cost_usd, (int, float))
            or not math.isfinite(float(max_cost_usd))
            or float(max_cost_usd) < 0
        ):
            raise SpecValidationError(
                f"Case '{case_id}': 'max_cost_usd' must be a finite non-negative number."
            )
        max_cost_usd = float(max_cost_usd)

    return EvalCase(
        id=case_id,
        prompt=prompt.strip(),
        expected_skill=expected_skill,
        expected_tools=expected_tools,
        forbidden_tools=forbidden_tools,
        arg_checks=arg_checks,
        negative=negative,
        max_steps=max_steps,
        max_cost_usd=max_cost_usd,
        tags=tags,
    )


def parse_eval_suite(data: Any, *, source_path: str | None = None) -> EvalSuite:
    """Validate and construct an EvalSuite from parsed YAML data."""
    if not isinstance(data, dict):
        raise SpecValidationError("Eval suite root must be a YAML mapping.")

    unknown_suite_keys = sorted(k for k in data if k not in _ALLOWED_SUITE_KEYS)
    if unknown_suite_keys:
        allowed = ", ".join(sorted(_ALLOWED_SUITE_KEYS))
        raise SpecValidationError(
            f"Unknown eval suite key(s): {', '.join(unknown_suite_keys)}. Allowed keys: {allowed}."
        )

    if "name" in data and data["name"] is not None:
        name = data["name"]
        if not isinstance(name, str) or not name.strip():
            raise SpecValidationError("Field 'name' must be a non-empty string.")
    else:
        name = Path(source_path).stem if source_path else "default-suite"

    skills_dir = data.get("skills_dir")
    if skills_dir is not None and not isinstance(skills_dir, str):
        raise SpecValidationError("Field 'skills_dir' must be a string or null.")

    tools_file = data.get("tools_file")
    if tools_file is not None and not isinstance(tools_file, str):
        raise SpecValidationError("Field 'tools_file' must be a string or null.")

    raw_version = data.get("version")
    version = "1" if raw_version is None else str(raw_version)

    raw_cases = data.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise SpecValidationError("Field 'cases' must be a non-empty list of eval cases.")

    cases: list[EvalCase] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_cases):
        case = _validate_case(item, idx)
        if case.id in seen_ids:
            raise SpecValidationError(f"Duplicate eval case id '{case.id}'.")
        seen_ids.add(case.id)
        cases.append(case)

    return EvalSuite(
        name=name.strip(),
        skills_dir=skills_dir,
        tools_file=tools_file,
        cases=cases,
        version=version,
        source_path=source_path,
    )


def load_eval_suite(path: str | Path) -> EvalSuite:
    """Load and validate an EvalSuite from a YAML file path."""
    suite_path = Path(path)
    if not suite_path.is_file():
        raise FileNotFoundError(f"Eval suite file not found: {suite_path}")
    try:
        raw_text = suite_path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        raise SpecValidationError(f"Cannot read eval suite {suite_path}: {exc}") from exc
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise SpecValidationError(f"Invalid YAML in {suite_path}: {exc}") from exc
    return parse_eval_suite(data, source_path=suite_path.as_posix())


STARTER_EVAL_SUITE_TEMPLATE = """# Starter evaluation suite for mcp-skill-gate
# Docs: https://github.com/xiaoyuCR7/mcp-skill-gate/blob/main/docs/EVAL.md
version: "1"
name: my-agent-suite
# Uncomment and point these at your project's skills directory and/or MCP server/manifest.
# skills_dir: ./skills
# tools_file: ./tools.json

cases:
  - id: happy-path-lookup
    prompt: "Look up invoice INV-1042"
    expected_skill: null
    expected_tools: []
    # arg_checks:
    #   lookup_invoice:
    #     invoice_id:
    #       regex: "^INV-\\\\d+$"
    tags: [smoke]
    max_steps: 4

  - id: distractor-small-talk
    prompt: "What is the weather in Tokyo right now?"
    negative: true
    forbidden_tools: []
    tags: [negative]
"""
