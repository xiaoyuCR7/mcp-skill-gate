"""Zero-dependency HTTP backends for live eval recording (OpenAI & Anthropic compatible)."""

from __future__ import annotations

import http.client
import json
import math
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from mcp_skill_gate.evaluator import BackendExecutionError, CaseTrace, ToolCall
from mcp_skill_gate.models import SkillSpec, ToolSpec
from mcp_skill_gate.spec import EvalCase

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-5"

# Approximate list pricing in USD per 1M tokens: (input_usd, output_usd).
# Override per run with --input-cost-per-1m / --output-cost-per-1m.
MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1-nano": (0.10, 0.40),
    "o1": (15.00, 60.00),
    "o3": (2.00, 8.00),
    "o3-mini": (1.10, 4.40),
    "o4-mini": (1.10, 4.40),
    "gpt-5": (1.25, 10.00),
    "gpt-5-mini": (0.25, 2.00),
    "gpt-5-nano": (0.05, 0.40),
    "claude-sonnet-4-6": (3.00, 15.00),
    "claude-opus-4-6": (15.00, 75.00),
    "claude-sonnet-4-5": (3.00, 15.00),
    "claude-sonnet-4": (3.00, 15.00),
    "claude-opus-4": (15.00, 75.00),
    "claude-haiku-4-5": (1.00, 5.00),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-3-5-haiku": (0.80, 4.00),
}

_REASONING_MODEL_PREFIXES = ("o1", "o3", "o4", "gpt-5")
_RETRYABLE_HTTP_STATUS = frozenset({408, 429, 500, 502, 503, 504, 529})
_LOCAL_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_MAX_SKILL_BODY_CHARS = 16_000
_SKILL_ROUTER_TOOL = "select_skill"


class LiveBackendError(BackendExecutionError):
    """Raised when a live HTTP recording backend fails configuration or request execution."""


def _normalize_model_name(model: str) -> str:
    """Strip gateway/router vendor prefixes (e.g. `openai/o3-mini` -> `o3-mini`)."""
    return model.rsplit("/", 1)[-1].strip().lower()


def _is_reasoning_model(model: str) -> bool:
    return _normalize_model_name(model).startswith(_REASONING_MODEL_PREFIXES)


def _validate_finite_cost(value: float | None, label: str) -> None:
    if value is not None and (not math.isfinite(value) or value < 0):
        raise LiveBackendError(f"{label} must be a finite non-negative number, got {value}.")


def _safe_int(val: Any) -> int:
    try:
        return int(val or 0)
    except (TypeError, ValueError):
        return 0


def estimate_cost_usd(
    model: str,
    input_tokens: int,
    output_tokens: int,
    *,
    input_cost_per_1m: float | None = None,
    output_cost_per_1m: float | None = None,
) -> float:
    """Estimate request cost in USD using explicit overrides or longest-prefix list pricing."""
    in_rate = input_cost_per_1m
    out_rate = output_cost_per_1m
    if in_rate is None or out_rate is None:
        lower = _normalize_model_name(model)
        matched_rates: tuple[float, float] | None = None
        best_len = -1
        for prefix, rates in MODEL_PRICING_PER_1M.items():
            if lower.startswith(prefix) and len(prefix) > best_len:
                matched_rates = rates
                best_len = len(prefix)
        if matched_rates is not None:
            if in_rate is None:
                in_rate = matched_rates[0]
            if out_rate is None:
                out_rate = matched_rates[1]
    in_val = (input_tokens * (in_rate or 0.0)) / 1_000_000.0
    out_val = (output_tokens * (out_rate or 0.0)) / 1_000_000.0
    return round(in_val + out_val, 6)


def _strip_non_standard_keys(node: Any) -> Any:
    if isinstance(node, dict):
        cleaned: dict[str, Any] = {}
        for k, v in node.items():
            if k == "pythonType":
                continue
            cleaned[k] = _strip_non_standard_keys(v)
        if cleaned.get("type") == "array" and "items" not in cleaned:
            cleaned["items"] = {"type": "string"}
        return cleaned
    if isinstance(node, list):
        return [_strip_non_standard_keys(item) for item in node]
    return node


def _sanitize_json_schema(schema: Any) -> dict[str, Any]:
    """Strip internal metadata keys and normalize empty untyped property schemas."""
    if not isinstance(schema, dict):
        return {"type": "object", "properties": {}}
    cleaned = _strip_non_standard_keys(schema)
    if not isinstance(cleaned, dict):
        return {"type": "object", "properties": {}}
    cleaned.setdefault("type", "object")
    props = cleaned.get("properties")
    if not isinstance(props, dict):
        cleaned["properties"] = {}
    else:
        norm_props: dict[str, Any] = {}
        for pname, pval in props.items():
            if isinstance(pval, dict) and not pval:
                norm_props[pname] = {"type": "string"}
            else:
                norm_props[pname] = pval
        cleaned["properties"] = norm_props
    return cleaned


def _skill_router_entry(skills: list[SkillSpec]) -> tuple[str, str, dict[str, Any]]:
    unique_names = list(dict.fromkeys(s.name for s in skills))
    return (
        _SKILL_ROUTER_TOOL,
        (
            "Select the single best matching Agent Skill for the user request, "
            "or omit if no skill applies."
        ),
        {
            "type": "object",
            "properties": {
                "skill_name": {
                    "type": "string",
                    "enum": unique_names,
                }
            },
            "required": ["skill_name"],
        },
    )


def _build_openai_tools(
    skills: list[SkillSpec],
    tools: list[ToolSpec],
    *,
    include_router: bool = True,
) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    if skills and include_router:
        name, desc, schema = _skill_router_entry(skills)
        payload.append(
            {
                "type": "function",
                "function": {"name": name, "description": desc, "parameters": schema},
            }
        )
    for tool in tools:
        schema = _sanitize_json_schema(tool.input_schema)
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


def _build_anthropic_tools(
    skills: list[SkillSpec],
    tools: list[ToolSpec],
    *,
    include_router: bool = True,
) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    if skills and include_router:
        name, desc, schema = _skill_router_entry(skills)
        payload.append({"name": name, "description": desc, "input_schema": schema})
    for tool in tools:
        schema = _sanitize_json_schema(tool.input_schema)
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


def _two_stage_router_prompt(skills: list[SkillSpec]) -> str:
    skill_lines = "\n".join(f"- {s.name}: {s.description}" for s in skills)
    return (
        "You are evaluating Stage 1 Agent Skill selection. "
        "Available skills:\n"
        f"{skill_lines}\n"
        f"Call `{_SKILL_ROUTER_TOOL}` if one skill applies to the user request. "
        "If no skill applies, respond directly without calling any tool."
    )


def _build_endpoint_url(base_url: str, suffix: str, *, ensure_v1: bool = False) -> str:
    parsed = urllib.parse.urlparse(base_url)
    path = parsed.path.rstrip("/")
    if not path.endswith(suffix):
        if ensure_v1 and not path.endswith("/v1"):
            path = f"{path}/v1"
        path = f"{path}{suffix}"
    return urllib.parse.urlunparse(parsed._replace(path=path))


def _is_local_base_url(base_url: str) -> bool:
    parsed = urllib.parse.urlparse(base_url)
    host = (parsed.hostname or "").lower()
    return host in _LOCAL_HOSTNAMES


def _retry_delay_seconds(
    exc: urllib.error.HTTPError | None,
    attempt: int,
    *,
    backoff_base: float,
    timeout: float,
) -> float:
    cap = max(0.0, min(timeout, 30.0))
    if exc is not None and exc.headers is not None:
        raw_after = exc.headers.get("Retry-After")
        if raw_after:
            try:
                parsed = float(raw_after.strip())
                if parsed >= 0:
                    return min(parsed, cap)
            except ValueError:
                pass
    return min(backoff_base * (2**attempt), cap)


def _post_json(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    *,
    timeout: float,
    max_retries: int = 2,
    backoff_base: float = 0.5,
) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise LiveBackendError(f"Invalid endpoint URL (must be http/https): {url!r}")
    data = json.dumps(body).encode("utf-8")
    raw = ""
    for attempt in range(max_retries + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
            break
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                pass
            if exc.code in _RETRYABLE_HTTP_STATUS and attempt < max_retries:
                time.sleep(
                    _retry_delay_seconds(
                        exc, attempt, backoff_base=backoff_base, timeout=timeout
                    )
                )
                continue
            raise LiveBackendError(f"HTTP {exc.code} from {url}: {detail}") from exc
        except urllib.error.URLError as exc:
            if attempt < max_retries:
                time.sleep(
                    _retry_delay_seconds(
                        None, attempt, backoff_base=backoff_base, timeout=timeout
                    )
                )
                continue
            raise LiveBackendError(f"Network error calling {url}: {exc.reason}") from exc
        except (TimeoutError, ConnectionResetError, http.client.HTTPException, OSError) as exc:
            transient = isinstance(
                exc,
                (
                    TimeoutError,
                    ConnectionResetError,
                    http.client.RemoteDisconnected,
                    http.client.IncompleteRead,
                    http.client.BadStatusLine,
                ),
            )
            if transient and attempt < max_retries:
                time.sleep(
                    _retry_delay_seconds(
                        None, attempt, backoff_base=backoff_base, timeout=timeout
                    )
                )
                continue
            raise LiveBackendError(f"Request error calling {url}: {exc}") from exc
        except UnicodeDecodeError as exc:
            raise LiveBackendError(f"Non-UTF-8 response from {url}: {exc}") from exc

    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LiveBackendError(f"Invalid JSON response from {url}: {exc}") from exc
    if not isinstance(decoded, dict):
        raise LiveBackendError(f"Unexpected non-object JSON response from {url}.")
    return decoded


def _read_api_key(env_var: str, *, allow_empty: bool = False) -> str:
    key = os.environ.get(env_var, "").strip()
    if not key and not allow_empty:
        raise LiveBackendError(
            f"Missing API key in environment variable '{env_var}'. "
            "Export it before running live eval recording."
        )
    return key


def _skill_body_text(skills: list[SkillSpec], selected_skill: str) -> str | None:
    for skill in skills:
        if skill.name == selected_skill:
            body = skill.body.strip()
            if len(body) > _MAX_SKILL_BODY_CHARS:
                return body[:_MAX_SKILL_BODY_CHARS] + "\n...[truncated]"
            return body or skill.description
    return None


def _parse_openai_tool_calls(
    message: dict[str, Any],
) -> tuple[str | None, str | None, list[ToolCall]]:
    selected_skill: str | None = None
    router_call_id: str | None = None
    called_tools: list[ToolCall] = []
    for tc in message.get("tool_calls") or []:
        fn = tc.get("function") if isinstance(tc, dict) else None
        if not isinstance(fn, dict):
            continue
        fn_name = str(fn.get("name", ""))
        raw_args = fn.get("arguments", "{}")
        try:
            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
        except (json.JSONDecodeError, TypeError, ValueError):
            parsed_args = {}
        if not isinstance(parsed_args, dict):
            parsed_args = {}
        if fn_name == _SKILL_ROUTER_TOOL:
            val = parsed_args.get("skill_name")
            if isinstance(val, str) and val:
                selected_skill = val
                cid = tc.get("id")
                router_call_id = str(cid) if cid else "call_select_skill"
        elif fn_name:
            called_tools.append(ToolCall(name=fn_name, args=parsed_args))
    return selected_skill, router_call_id, called_tools


def _parse_anthropic_blocks(
    blocks: list[Any],
) -> tuple[str | None, str | None, list[ToolCall], list[str]]:
    selected_skill: str | None = None
    router_block_id: str | None = None
    called_tools: list[ToolCall] = []
    text_parts: list[str] = []
    for block in blocks:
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
                    bid = block.get("id")
                    router_block_id = str(bid) if bid else "tu_select_skill"
            elif bname:
                called_tools.append(ToolCall(name=bname, args=parsed_args))
        elif btype == "text" and isinstance(block.get("text"), str):
            text_parts.append(block["text"])
    return selected_skill, router_block_id, called_tools, text_parts


class OpenAICompatibleBackend:
    """Zero-dependency HTTP backend for OpenAI-compatible Chat Completions APIs."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_OPENAI_MODEL,
        base_url: str = DEFAULT_OPENAI_BASE_URL,
        api_key_env: str = "OPENAI_API_KEY",
        timeout: float = 30.0,
        input_cost_per_1m: float | None = None,
        output_cost_per_1m: float | None = None,
        two_stage: bool = False,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        if not math.isfinite(timeout) or timeout <= 0:
            raise LiveBackendError(f"timeout must be positive and finite, got {timeout}.")
        _validate_finite_cost(input_cost_per_1m, "input_cost_per_1m")
        _validate_finite_cost(output_cost_per_1m, "output_cost_per_1m")
        self.timeout = timeout
        self.input_cost_per_1m = input_cost_per_1m
        self.output_cost_per_1m = output_cost_per_1m
        self.two_stage = bool(two_stage)
        self.name = f"openai:{model}"

    def validate_config(self) -> None:
        _read_api_key(self.api_key_env, allow_empty=_is_local_base_url(self.base_url))

    def run_case(
        self,
        case: EvalCase,
        skills: list[SkillSpec],
        tools: list[ToolSpec],
    ) -> CaseTrace:
        api_key = _read_api_key(
            self.api_key_env, allow_empty=_is_local_base_url(self.base_url)
        )
        url = _build_endpoint_url(self.base_url, "/chat/completions", ensure_v1=False)
        use_two_stage = self.two_stage and bool(skills)
        sys_prompt = (
            _two_stage_router_prompt(skills) if use_two_stage else _system_prompt(skills)
        )
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": case.prompt},
        ]
        req_body: dict[str, Any] = {"model": self.model, "messages": messages}
        if not _is_reasoning_model(self.model):
            req_body["temperature"] = 0
        api_tools = (
            _build_openai_tools(skills, [], include_router=True)
            if use_two_stage
            else _build_openai_tools(skills, tools)
        )
        if api_tools:
            req_body["tools"] = api_tools
            req_body["tool_choice"] = "auto"

        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        start = time.perf_counter()
        data = _post_json(url, headers, req_body, timeout=self.timeout)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        choices = data.get("choices") or []
        raw_msg = choices[0].get("message") if choices and isinstance(choices[0], dict) else None
        message = raw_msg if isinstance(raw_msg, dict) else {}
        selected_skill, router_call_id, called_tools = _parse_openai_tool_calls(message)

        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        in_tok = _safe_int(usage.get("prompt_tokens"))
        out_tok = _safe_int(usage.get("completion_tokens"))
        raw_content = message.get("content") if isinstance(message.get("content"), str) else ""

        if use_two_stage and not called_tools and tools:
            if selected_skill:
                skill_body = _skill_body_text(skills, selected_skill)
                stage2_msgs = [
                    *messages,
                    {
                        "role": "assistant",
                        "content": raw_content or None,
                        "tool_calls": [
                            {
                                "id": router_call_id or "call_select_skill",
                                "type": "function",
                                "function": {
                                    "name": _SKILL_ROUTER_TOOL,
                                    "arguments": json.dumps({"skill_name": selected_skill}),
                                },
                            }
                        ],
                    },
                    {
                        "role": "tool",
                        "tool_call_id": router_call_id or "call_select_skill",
                        "content": (
                            f"Loaded skill `{selected_skill}` instructions:\n\n{skill_body or ''}"
                        ),
                    },
                ]
            else:
                stage2_msgs = [
                    {"role": "system", "content": _system_prompt([])},
                    {"role": "user", "content": case.prompt},
                ]
            stage2_body: dict[str, Any] = {
                "model": self.model,
                "messages": stage2_msgs,
                "tools": _build_openai_tools([], tools, include_router=False),
                "tool_choice": "auto",
            }
            if not _is_reasoning_model(self.model):
                stage2_body["temperature"] = 0
            t2_start = time.perf_counter()
            data2 = _post_json(url, headers, stage2_body, timeout=self.timeout)
            elapsed_ms += (time.perf_counter() - t2_start) * 1000.0
            c2 = data2.get("choices") or []
            raw_m2 = c2[0].get("message") if c2 and isinstance(c2[0], dict) else None
            m2 = raw_m2 if isinstance(raw_m2, dict) else {}
            _, _, stage2_tools = _parse_openai_tool_calls(m2)
            called_tools.extend(stage2_tools)
            usage2 = data2.get("usage") if isinstance(data2.get("usage"), dict) else {}
            in_tok += _safe_int(usage2.get("prompt_tokens"))
            out_tok += _safe_int(usage2.get("completion_tokens"))
            if isinstance(m2.get("content"), str) and m2["content"]:
                raw_content = m2["content"]

        cost_usd = estimate_cost_usd(
            self.model,
            in_tok,
            out_tok,
            input_cost_per_1m=self.input_cost_per_1m,
            output_cost_per_1m=self.output_cost_per_1m,
        )
        steps = (1 if selected_skill else 0) + len(called_tools)

        return CaseTrace(
            case_id=case.id,
            selected_skill=selected_skill,
            called_tools=called_tools,
            steps=steps,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=cost_usd,
            latency_ms=elapsed_ms,
            backend=self.name,
            raw_output=raw_content,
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
        input_cost_per_1m: float | None = None,
        output_cost_per_1m: float | None = None,
        two_stage: bool = False,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        if not math.isfinite(timeout) or timeout <= 0:
            raise LiveBackendError(f"timeout must be positive and finite, got {timeout}.")
        _validate_finite_cost(input_cost_per_1m, "input_cost_per_1m")
        _validate_finite_cost(output_cost_per_1m, "output_cost_per_1m")
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.input_cost_per_1m = input_cost_per_1m
        self.output_cost_per_1m = output_cost_per_1m
        self.two_stage = bool(two_stage)
        self.name = f"anthropic:{model}"

    def validate_config(self) -> None:
        _read_api_key(self.api_key_env, allow_empty=_is_local_base_url(self.base_url))

    def run_case(
        self,
        case: EvalCase,
        skills: list[SkillSpec],
        tools: list[ToolSpec],
    ) -> CaseTrace:
        api_key = _read_api_key(
            self.api_key_env, allow_empty=_is_local_base_url(self.base_url)
        )
        url = _build_endpoint_url(self.base_url, "/messages", ensure_v1=True)
        use_two_stage = self.two_stage and bool(skills)
        system_text = _two_stage_router_prompt(skills) if use_two_stage else _system_prompt(skills)
        messages: list[dict[str, Any]] = [{"role": "user", "content": case.prompt}]
        req_body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": 0,
            "system": system_text,
            "messages": messages,
        }
        api_tools = (
            _build_anthropic_tools(skills, [], include_router=True)
            if use_two_stage
            else _build_anthropic_tools(skills, tools)
        )
        if api_tools:
            req_body["tools"] = api_tools

        headers = {
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        if api_key:
            headers["x-api-key"] = api_key

        start = time.perf_counter()
        data = _post_json(url, headers, req_body, timeout=self.timeout)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        raw_blocks = data.get("content") or []
        selected_skill, router_block_id, called_tools, text_parts = _parse_anthropic_blocks(
            raw_blocks
        )
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        in_tok = _safe_int(usage.get("input_tokens"))
        out_tok = _safe_int(usage.get("output_tokens"))

        if use_two_stage and not called_tools and tools:
            if selected_skill:
                skill_body = _skill_body_text(skills, selected_skill)
                stage2_system = system_text
                stage2_msgs = [
                    *messages,
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": router_block_id or "tu_select_skill",
                                "name": _SKILL_ROUTER_TOOL,
                                "input": {"skill_name": selected_skill},
                            }
                        ],
                    },
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": router_block_id or "tu_select_skill",
                                "content": (
                                    f"Loaded skill `{selected_skill}` instructions:\n\n"
                                    f"{skill_body or ''}"
                                ),
                            }
                        ],
                    },
                ]
            else:
                stage2_system = _system_prompt([])
                stage2_msgs = [{"role": "user", "content": case.prompt}]
            stage2_body: dict[str, Any] = {
                "model": self.model,
                "max_tokens": self.max_tokens,
                "temperature": 0,
                "system": stage2_system,
                "messages": stage2_msgs,
                "tools": _build_anthropic_tools([], tools, include_router=False),
            }
            t2_start = time.perf_counter()
            data2 = _post_json(url, headers, stage2_body, timeout=self.timeout)
            elapsed_ms += (time.perf_counter() - t2_start) * 1000.0
            _, _, stage2_tools, stage2_texts = _parse_anthropic_blocks(
                data2.get("content") or []
            )
            called_tools.extend(stage2_tools)
            text_parts.extend(stage2_texts)
            usage2 = data2.get("usage") if isinstance(data2.get("usage"), dict) else {}
            in_tok += _safe_int(usage2.get("input_tokens"))
            out_tok += _safe_int(usage2.get("output_tokens"))

        cost_usd = estimate_cost_usd(
            self.model,
            in_tok,
            out_tok,
            input_cost_per_1m=self.input_cost_per_1m,
            output_cost_per_1m=self.output_cost_per_1m,
        )
        steps = (1 if selected_skill else 0) + len(called_tools)

        return CaseTrace(
            case_id=case.id,
            selected_skill=selected_skill,
            called_tools=called_tools,
            steps=steps,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=cost_usd,
            latency_ms=elapsed_ms,
            backend=self.name,
            raw_output="\n".join(text_parts),
        )
