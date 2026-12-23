"""Zero-dependency HTTP backends for live eval recording (OpenAI & Anthropic compatible)."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

from mcp_skill_gate.evaluator import CaseTrace, ToolCall
from mcp_skill_gate.models import SkillSpec, ToolSpec
from mcp_skill_gate.spec import EvalCase

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_ANTHROPIC_MODEL = "claude-3-5-sonnet-latest"

_SKILL_ROUTER_TOOL = "select_skill"


class LiveBackendError(RuntimeError):
    """Raised when a live HTTP recording backend fails configuration or request execution."""


def _build_openai_tools(skills: list[SkillSpec], tools: list[ToolSpec]) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    if skills:
        skill_names = [s.name for s in skills]
        payload.append(
            {
                "type": "function",
                "function": {
                    "name": _SKILL_ROUTER_TOOL,
                    "description": (
                        "Select the single best matching Agent Skill for the user request, "
                        "or omit if no skill applies."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "skill_name": {
                                "type": "string",
                                "enum": skill_names,
                            }
                        },
                        "required": ["skill_name"],
                    },
                },
            }
        )
    for tool in tools:
        schema = tool.input_schema or {"type": "object", "properties": {}}
        payload.append(
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description or f"Invoke {tool.name}.",
                    "parameters": schema,
                },
            }
        )
    return payload


def _build_anthropic_tools(skills: list[SkillSpec], tools: list[ToolSpec]) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    if skills:
        payload.append(
            {
                "name": _SKILL_ROUTER_TOOL,
                "description": (
                    "Select the single best matching Agent Skill for the user request, "
                    "or omit if no skill applies."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "skill_name": {
                            "type": "string",
                            "enum": [s.name for s in skills],
                        }
                    },
                    "required": ["skill_name"],
                },
            }
        )
    for tool in tools:
        schema = tool.input_schema or {"type": "object", "properties": {}}
        payload.append(
            {
                "name": tool.name,
                "description": tool.description or f"Invoke {tool.name}.",
                "input_schema": schema,
            }
        )
    return payload


def _system_prompt(skills: list[SkillSpec]) -> str:
    if not skills:
        return (
            "You are evaluating MCP tool routing. Call the appropriate tool(s) for the request, "
            "or respond directly without tool calls if none apply."
        )
    skill_lines = "\n".join(f"- {s.name}: {s.description}" for s in skills)
    return (
        "You are evaluating Agent Skill and MCP tool routing. "
        "Available skills:\n"
        f"{skill_lines}\n"
        f"Call `{_SKILL_ROUTER_TOOL}` when a skill matches, and call any needed MCP tools. "
        "If the request is unrelated to all skills and tools, respond without calling any tool."
    )


def _post_json(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    *,
    timeout: float,
) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        raise LiveBackendError(f"HTTP {exc.code} from {url}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise LiveBackendError(f"Network error calling {url}: {exc.reason}") from exc

    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LiveBackendError(f"Invalid JSON response from {url}: {exc}") from exc
    if not isinstance(decoded, dict):
        raise LiveBackendError(f"Unexpected non-object JSON response from {url}.")
    return decoded


def _read_api_key(env_var: str) -> str:
    key = os.environ.get(env_var, "").strip()
    if not key:
        raise LiveBackendError(
            f"Missing API key in environment variable '{env_var}'. "
            "Export it before running live eval recording."
        )
    return key


class OpenAICompatibleBackend:
    """Zero-dependency HTTP backend for OpenAI-compatible Chat Completions APIs."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_OPENAI_MODEL,
        base_url: str = DEFAULT_OPENAI_BASE_URL,
        api_key_env: str = "OPENAI_API_KEY",
        timeout: float = 30.0,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.timeout = timeout
        self.name = f"openai:{model}"

    def run_case(
        self,
        case: EvalCase,
        skills: list[SkillSpec],
        tools: list[ToolSpec],
    ) -> CaseTrace:
        api_key = _read_api_key(self.api_key_env)
        url = f"{self.base_url}/chat/completions"
        req_body: dict[str, Any] = {
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": _system_prompt(skills)},
                {"role": "user", "content": case.prompt},
            ],
        }
        api_tools = _build_openai_tools(skills, tools)
        if api_tools:
            req_body["tools"] = api_tools
            req_body["tool_choice"] = "auto"

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        start = time.perf_counter()
        data = _post_json(url, headers, req_body, timeout=self.timeout)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        choices = data.get("choices") or []
        message = choices[0].get("message", {}) if choices and isinstance(choices[0], dict) else {}
        selected_skill: str | None = None
        called_tools: list[ToolCall] = []

        for tc in message.get("tool_calls") or []:
            fn = tc.get("function") if isinstance(tc, dict) else None
            if not isinstance(fn, dict):
                continue
            fn_name = str(fn.get("name", ""))
            raw_args = fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except (json.JSONDecodeError, TypeError):
                parsed_args = {}
            if not isinstance(parsed_args, dict):
                parsed_args = {}
            if fn_name == _SKILL_ROUTER_TOOL:
                val = parsed_args.get("skill_name")
                if isinstance(val, str) and val:
                    selected_skill = val
            elif fn_name:
                called_tools.append(ToolCall(name=fn_name, args=parsed_args))

        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        in_tok = int(usage.get("prompt_tokens", 0) or 0)
        out_tok = int(usage.get("completion_tokens", 0) or 0)
        raw_content = message.get("content")
        steps = (1 if selected_skill else 0) + len(called_tools)

        return CaseTrace(
            case_id=case.id,
            selected_skill=selected_skill,
            called_tools=called_tools,
            steps=steps,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=0.0,
            latency_ms=elapsed_ms,
            backend=self.name,
            raw_output=raw_content if isinstance(raw_content, str) else "",
        )


class AnthropicCompatibleBackend:
    """Zero-dependency HTTP backend for Anthropic-compatible Messages APIs."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_ANTHROPIC_MODEL,
        base_url: str = DEFAULT_ANTHROPIC_BASE_URL,
        api_key_env: str = "ANTHROPIC_API_KEY",
        timeout: float = 30.0,
        max_tokens: int = 1024,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.name = f"anthropic:{model}"

    def run_case(
        self,
        case: EvalCase,
        skills: list[SkillSpec],
        tools: list[ToolSpec],
    ) -> CaseTrace:
        api_key = _read_api_key(self.api_key_env)
        url = (
            f"{self.base_url}/messages"
            if self.base_url.endswith("/v1")
            else f"{self.base_url}/v1/messages"
        )
        req_body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": 0,
            "system": _system_prompt(skills),
            "messages": [{"role": "user", "content": case.prompt}],
        }
        api_tools = _build_anthropic_tools(skills, tools)
        if api_tools:
            req_body["tools"] = api_tools

        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        start = time.perf_counter()
        data = _post_json(url, headers, req_body, timeout=self.timeout)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        selected_skill: str | None = None
        called_tools: list[ToolCall] = []
        text_parts: list[str] = []

        for block in data.get("content") or []:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "tool_use":
                bname = str(block.get("name", ""))
                binput = block.get("input")
                parsed_args = dict(binput) if isinstance(binput, dict) else {}
                if bname == _SKILL_ROUTER_TOOL:
                    val = parsed_args.get("skill_name")
                    if isinstance(val, str) and val:
                        selected_skill = val
                elif bname:
                    called_tools.append(ToolCall(name=bname, args=parsed_args))
            elif btype == "text" and isinstance(block.get("text"), str):
                text_parts.append(block["text"])

        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        in_tok = int(usage.get("input_tokens", 0) or 0)
        out_tok = int(usage.get("output_tokens", 0) or 0)
        steps = (1 if selected_skill else 0) + len(called_tools)

        return CaseTrace(
            case_id=case.id,
            selected_skill=selected_skill,
            called_tools=called_tools,
            steps=steps,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=0.0,
            latency_ms=elapsed_ms,
            backend=self.name,
            raw_output="\n".join(text_parts),
        )
