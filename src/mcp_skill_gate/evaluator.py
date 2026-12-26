"""Deterministic evaluation runner for YAML suites, cassettes, and offline routing."""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from mcp_skill_gate._version import __version__
from mcp_skill_gate.cassette import Cassette, CassetteError, canonical_json
from mcp_skill_gate.conflict import _CJK_RUN_RE, _CJK_STOPWORDS
from mcp_skill_gate.mcp_scanner import scan_mcp_tools
from mcp_skill_gate.models import SkillSpec, ToolSpec
from mcp_skill_gate.skill_scanner import scan_skills
from mcp_skill_gate.spec import ARG_MATCHER_OPS, EvalCase, EvalSuite


class BackendExecutionError(RuntimeError):
    """Raised when an eval backend fails to execute a single case."""

_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "help",
        "how",
        "i",
        "in",
        "into",
        "is",
        "it",
        "me",
        "my",
        "of",
        "on",
        "or",
        "please",
        "that",
        "the",
        "this",
        "to",
        "use",
        "with",
        "you",
        "your",
    }
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> set[str]:
    tokens = {
        tok
        for tok in _TOKEN_RE.findall(text.lower())
        if len(tok) > 1 and tok not in _STOPWORDS
    }
    for run in _CJK_RUN_RE.findall(text):
        if len(run) >= 2:
            for i in range(len(run) - 1):
                bg = run[i : i + 2]
                if bg not in _CJK_STOPWORDS:
                    tokens.add(bg)
    return tokens


@dataclass(slots=True)
class ToolCall:
    """Single tool invocation captured in an eval trace."""

    name: str
    args: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "args": dict(self.args)}


@dataclass(slots=True)
class CaseTrace:
    """Execution trace returned by a RunnerBackend for one eval case."""

    case_id: str
    selected_skill: str | None = None
    called_tools: list[ToolCall] = field(default_factory=list)
    steps: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    backend: str = "offline-heuristic"
    raw_output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "selected_skill": self.selected_skill,
            "called_tools": [call.to_dict() for call in self.called_tools],
            "steps": self.steps,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": round(self.cost_usd, 6),
            "latency_ms": round(self.latency_ms, 2),
            "backend": self.backend,
            "raw_output": self.raw_output,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CaseTrace:
        if not isinstance(raw, dict):
            raise ValueError("Malformed cassette response: expected a JSON object.")
        case_id = raw.get("case_id")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("Malformed cassette response: missing non-empty string 'case_id'.")
        selected_skill = raw.get("selected_skill")
        if selected_skill is not None and not isinstance(selected_skill, str):
            raise ValueError(
                "Malformed cassette response: 'selected_skill' must be a string or null."
            )
        raw_calls = raw.get("called_tools", [])
        if not isinstance(raw_calls, list):
            raise ValueError("Malformed cassette response: 'called_tools' must be a list.")
        calls: list[ToolCall] = []
        for idx, item in enumerate(raw_calls):
            if not isinstance(item, dict):
                raise ValueError(
                    f"Malformed cassette response: called_tools[{idx}] must be a JSON object."
                )
            tool_name = item.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                raise ValueError(
                    f"Malformed cassette response: called_tools[{idx}] missing string 'name'."
                )
            tool_args = item.get("args")
            if tool_args is not None and not isinstance(tool_args, dict):
                raise ValueError(
                    f"Malformed cassette response: called_tools[{idx}].args must be a JSON object."
                )
            calls.append(ToolCall(name=tool_name, args=dict(tool_args or {})))
        try:
            steps = int(raw.get("steps", 0))
            input_tokens = int(raw.get("input_tokens", 0))
            output_tokens = int(raw.get("output_tokens", 0))
            cost_usd = float(raw.get("cost_usd", 0.0))
            latency_ms = float(raw.get("latency_ms", 0.0))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Malformed cassette response numeric field: {exc}") from exc
        return cls(
            case_id=case_id,
            selected_skill=selected_skill,
            called_tools=calls,
            steps=steps,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
            backend=str(raw.get("backend", "cassette")),
            raw_output=str(raw.get("raw_output", "")),
        )


class RunnerBackend(Protocol):
    """Pluggable adapter interface for offline, cassette, or live LLM/MCP runners."""

    name: str

    def run_case(
        self,
        case: EvalCase,
        skills: list[SkillSpec],
        tools: list[ToolSpec],
    ) -> CaseTrace: ...


def _extract_simple_args(prompt: str, tool: ToolSpec) -> dict[str, Any]:
    """Extract deterministic heuristic arguments from a prompt against tool schema keys."""
    args: dict[str, Any] = {}
    schema = tool.input_schema or {}
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return args

    # Extract quoted substrings or filename tokens when matching property names.
    quoted = re.findall(r"""['"]([^'"]+)['"]""", prompt)
    file_match = re.search(r"[\w./-]+\.(?:pdf|json|yaml|yml|md|txt|csv)", prompt, re.IGNORECASE)

    for prop_name in props:
        lower_prop = prop_name.lower()
        kv_match = re.search(
            rf"\b{re.escape(prop_name)}\s*[:=]\s*([^\s,;]+)", prompt, re.IGNORECASE
        )
        if kv_match:
            args[prop_name] = kv_match.group(1)
        elif file_match and any(k in lower_prop for k in ("file", "path", "input", "doc", "pdf")):
            args[prop_name] = file_match.group(0)
        elif quoted and any(k in lower_prop for k in ("query", "text", "name", "title")):
            args[prop_name] = quoted[0]
    return args


class OfflineHeuristicBackend:
    """Zero-API-key lexical router for deterministic CI demos and baseline checks."""

    name = "offline-heuristic"

    def __init__(self, *, skill_threshold: float = 0.12, tool_threshold: float = 0.15) -> None:
        self.skill_threshold = skill_threshold
        self.tool_threshold = tool_threshold

    def _score(self, prompt_tokens: set[str], text: str) -> float:
        if not prompt_tokens:
            return 0.0
        target_tokens = _tokenize(text)
        if not target_tokens:
            return 0.0
        overlap = prompt_tokens & target_tokens
        if not overlap:
            return 0.0
        return len(overlap) / max(1, min(len(prompt_tokens), len(target_tokens)))

    def run_case(
        self,
        case: EvalCase,
        skills: list[SkillSpec],
        tools: list[ToolSpec],
    ) -> CaseTrace:
        prompt_tokens = _tokenize(case.prompt)

        best_skill: str | None = None
        best_skill_score = 0.0
        for skill in skills:
            candidate_text = f"{skill.name.replace('-', ' ').replace('_', ' ')} {skill.description}"
            score = self._score(prompt_tokens, candidate_text)
            if score > best_skill_score or (
                score > 0.0
                and score == best_skill_score
                and best_skill is not None
                and skill.name < best_skill
            ):
                best_skill_score = score
                best_skill = skill.name
        if best_skill_score < self.skill_threshold:
            best_skill = None

        scored_tools: list[tuple[float, ToolSpec]] = []
        for tool in tools:
            candidate_text = f"{tool.name.replace('-', ' ').replace('_', ' ')} {tool.description}"
            score = self._score(prompt_tokens, candidate_text)
            if score >= self.tool_threshold:
                scored_tools.append((score, tool))
        scored_tools.sort(key=lambda pair: (-pair[0], pair[1].name))
        called = [
            ToolCall(name=tool.name, args=_extract_simple_args(case.prompt, tool))
            for _, tool in scored_tools[:2]
        ]

        steps = (1 if best_skill else 0) + len(called)
        input_tokens = max(8, len(case.prompt.split()) * 2 + 12)
        output_tokens = 12 + steps * 8
        cost_usd = round((input_tokens * 0.000001) + (output_tokens * 0.000002), 6)

        return CaseTrace(
            case_id=case.id,
            selected_skill=best_skill,
            called_tools=called,
            steps=steps,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost_usd,
            latency_ms=0.5,
            backend=self.name,
        )


def _catalog_fingerprint(
    skills: list[SkillSpec],
    tools: list[ToolSpec],
    *,
    include_skill_body: bool = False,
) -> str:
    """Compute a deterministic hash of skill/tool definitions so catalog drift breaks replay."""
    if include_skill_body:
        skill_entries = sorted(
            (
                (
                    s.name,
                    s.description,
                    hashlib.sha256(s.body.encode("utf-8")).hexdigest()[:16],
                )
                for s in skills
            ),
            key=lambda item: (item[0], item[1], item[2]),
        )
    else:
        skill_entries = sorted(
            ((s.name, s.description) for s in skills),
            key=lambda item: (item[0], item[1]),
        )
    catalog = {
        "skills": skill_entries,
        "tools": sorted(
            ((t.name, t.description, t.input_schema) for t in tools),
            key=lambda item: (item[0], item[1]),
        ),
    }
    return hashlib.sha256(canonical_json(catalog).encode("utf-8")).hexdigest()[:16]


def build_cassette_request(
    case: EvalCase,
    backend_name: str,
    *,
    skills: list[SkillSpec] | None = None,
    tools: list[ToolSpec] | None = None,
    two_stage: bool = False,
    run_index: int = 0,
) -> dict[str, Any]:
    """Build the canonical request dictionary used for cassette fingerprinting."""
    request: dict[str, Any] = {
        "backend": backend_name,
        "case_id": case.id,
        "prompt": case.prompt,
    }
    if skills or tools:
        request["catalog_sha"] = _catalog_fingerprint(
            skills or [], tools or [], include_skill_body=two_stage
        )
    if two_stage:
        request["two_stage"] = True
    if run_index > 0:
        request["run_index"] = run_index
    return request


class CassetteBackend:
    """Wraps a Cassette with an optional fallback backend for record/update/replay/strict modes."""

    def __init__(
        self,
        cassette: Cassette,
        fallback: RunnerBackend | None = None,
    ) -> None:
        self.cassette = cassette
        self.fallback = fallback or OfflineHeuristicBackend()
        self.name = f"cassette:{cassette.mode}"

    def run_case(
        self,
        case: EvalCase,
        skills: list[SkillSpec],
        tools: list[ToolSpec],
    ) -> CaseTrace:
        return self.run_case_indexed(case, skills, tools, run_index=0)

    def run_case_indexed(
        self,
        case: EvalCase,
        skills: list[SkillSpec],
        tools: list[ToolSpec],
        *,
        run_index: int = 0,
    ) -> CaseTrace:
        two_stage = bool(getattr(self.fallback, "two_stage", False))
        request = build_cassette_request(
            case,
            self.fallback.name,
            skills=skills,
            tools=tools,
            two_stage=two_stage,
            run_index=run_index,
        )
        key_id = case.id if run_index == 0 else f"{case.id}#r{run_index}"
        if self.cassette.mode == "record":
            trace = self.fallback.run_case(case, skills, tools)
            self.cassette.record(key_id, request, trace.to_dict())
            return trace

        entry = self.cassette.lookup(key_id, request)
        if entry is not None:
            trace = CaseTrace.from_dict(entry.response)
            trace.backend = self.name
            return trace

        trace = self.fallback.run_case(case, skills, tools)
        if self.cassette.mode == "update":
            self.cassette.record(key_id, request, trace.to_dict())
        return trace


@dataclass(slots=True)
class CaseResult:
    """Evaluation outcome for a single EvalCase."""

    case: EvalCase
    trace: CaseTrace
    passed: bool
    failures: list[str] = field(default_factory=list)
    trigger_classification: str = "tn"  # tp, fp, tn, fn
    tool_match: bool = True
    arg_match: bool = True
    forbidden_hit: bool = False
    budget_ok: bool = True
    runs_passed: int = 1
    runs_total: int = 1
    aggregate_steps: int | None = None
    aggregate_tokens: int | None = None
    aggregate_cost_usd: float | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.case.id,
            "prompt": self.case.prompt,
            "negative": self.case.negative,
            "expected_skill": self.case.expected_skill,
            "expected_tools": list(self.case.expected_tools),
            "forbidden_tools": list(self.case.forbidden_tools),
            "actual_skill": self.trace.selected_skill,
            "actual_tools": [c.to_dict() for c in self.trace.called_tools],
            "steps": self.aggregate_steps if self.aggregate_steps is not None else self.trace.steps,
            "tokens": (
                self.aggregate_tokens
                if self.aggregate_tokens is not None
                else (self.trace.input_tokens + self.trace.output_tokens)
            ),
            "cost_usd": round(
                self.aggregate_cost_usd
                if self.aggregate_cost_usd is not None
                else self.trace.cost_usd,
                6,
            ),
            "passed": self.passed,
            "trigger_classification": self.trigger_classification,
            "tool_match": self.tool_match,
            "arg_match": self.arg_match,
            "forbidden_hit": self.forbidden_hit,
            "budget_ok": self.budget_ok,
            "failures": list(self.failures),
            "backend": self.trace.backend,
        }
        if self.runs_total > 1:
            payload["runs_passed"] = self.runs_passed
            payload["runs_total"] = self.runs_total
            payload["pass_rate"] = round(self.runs_passed / self.runs_total, 4)
        return payload


@dataclass(slots=True)
class EvalReport:
    """Aggregated evaluation report for a YAML suite run."""

    suite_name: str
    backend: str
    results: list[CaseResult] = field(default_factory=list)
    duration_ms: float = 0.0
    suite_path: str | None = None
    runs: int = 1

    @property
    def total_cases(self) -> int:
        return len(self.results)

    @property
    def passed_cases(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def failed_cases(self) -> int:
        return sum(1 for r in self.results if not r.passed)

    @property
    def trigger_precision(self) -> float:
        tp = sum(1 for r in self.results if r.trigger_classification == "tp")
        fp = sum(1 for r in self.results if r.trigger_classification == "fp")
        return tp / (tp + fp) if (tp + fp) else 1.0

    @property
    def trigger_recall(self) -> float:
        tp = sum(1 for r in self.results if r.trigger_classification == "tp")
        fn = sum(1 for r in self.results if r.trigger_classification == "fn")
        return tp / (tp + fn) if (tp + fn) else 1.0

    @property
    def trigger_f1(self) -> float:
        p = self.trigger_precision
        r = self.trigger_recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    @property
    def false_positive_rate(self) -> float:
        fp = sum(1 for r in self.results if r.trigger_classification == "fp")
        tn = sum(1 for r in self.results if r.trigger_classification == "tn")
        return fp / (fp + tn) if (fp + tn) else 0.0

    @property
    def tool_accuracy(self) -> float:
        applicable = [r for r in self.results if r.case.expected_tools]
        if not applicable:
            return 1.0
        return sum(1 for r in applicable if r.tool_match) / len(applicable)

    @property
    def pass_at_k(self) -> float:
        if not self.results:
            return 1.0
        return sum(1 for r in self.results if r.runs_passed >= 1) / len(self.results)

    @property
    def pass_all_k(self) -> float:
        if not self.results:
            return 1.0
        return sum(1 for r in self.results if r.runs_passed == r.runs_total) / len(self.results)

    @property
    def total_steps(self) -> int:
        return sum(
            r.aggregate_steps if r.aggregate_steps is not None else r.trace.steps
            for r in self.results
        )

    @property
    def total_tokens(self) -> int:
        return sum(
            r.aggregate_tokens
            if r.aggregate_tokens is not None
            else (r.trace.input_tokens + r.trace.output_tokens)
            for r in self.results
        )

    @property
    def total_cost_usd(self) -> float:
        return sum(
            r.aggregate_cost_usd if r.aggregate_cost_usd is not None else r.trace.cost_usd
            for r in self.results
        )

    def should_fail(self) -> bool:
        return self.failed_cases > 0

    def summary(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "total_cases": self.total_cases,
            "passed_cases": self.passed_cases,
            "failed_cases": self.failed_cases,
            "trigger_precision": round(self.trigger_precision, 4),
            "trigger_recall": round(self.trigger_recall, 4),
            "trigger_f1": round(self.trigger_f1, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "tool_accuracy": round(self.tool_accuracy, 4),
            "total_steps": self.total_steps,
            "total_tokens": self.total_tokens,
            "total_cost_usd": round(self.total_cost_usd, 6),
            "duration_ms": round(self.duration_ms, 2),
        }
        if self.runs > 1:
            payload["runs"] = self.runs
            payload["pass_at_k"] = round(self.pass_at_k, 4)
            payload["pass_all_k"] = round(self.pass_all_k, 4)
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "mcp-skill-gate",
            "version": __version__,
            "kind": "eval",
            "suite_name": self.suite_name,
            "backend": self.backend,
            "summary": self.summary(),
            "cases": [r.to_dict() for r in self.results],
        }


def _match_arg_value(actual_args: dict[str, Any], key: str, expected: Any) -> bool:
    if isinstance(expected, dict) and expected and set(expected).issubset(ARG_MATCHER_OPS):
        if "exists" in expected:
            exists_actual = key in actual_args and actual_args[key] is not None
            if exists_actual != expected["exists"]:
                return False
            if not expected["exists"] and len(expected) == 1:
                return True
        if key not in actual_args:
            return False
        val = actual_args[key]
        if "eq" in expected and val != expected["eq"]:
            return False
        if "contains" in expected:
            needle = expected["contains"]
            if isinstance(val, (list, tuple, set)):
                if needle not in val:
                    return False
            elif str(needle) not in str(val):
                return False
        if "regex" in expected and re.search(str(expected["regex"]), str(val)) is None:
            return False
        if "in" in expected and val not in expected["in"]:
            return False
        if "subset" in expected:
            sub = expected["subset"]
            if not isinstance(val, dict) or not isinstance(sub, dict):
                return False
            if not all(_match_arg_value(val, sk, sv) for sk, sv in sub.items()):
                return False
        return True
    return key in actual_args and actual_args[key] == expected


def _evaluate_case(case: EvalCase, trace: CaseTrace) -> CaseResult:
    failures: list[str] = []
    called_names = [call.name for call in trace.called_tools]
    called_map: dict[str, list[dict[str, Any]]] = {}
    for call in trace.called_tools:
        called_map.setdefault(call.name, []).append(call.args)

    # Expected tools check
    missing_tools = [t for t in case.expected_tools if t not in called_names]
    tool_match = not missing_tools

    # Trigger classification
    if case.negative:
        triggered = trace.selected_skill is not None or bool(called_names)
        if triggered:
            cls = "fp"
            failures.append(
                f"Distractor triggered skill={trace.selected_skill!r} tools={called_names!r}."
            )
        else:
            cls = "tn"
    elif case.expected_skill is not None:
        if trace.selected_skill == case.expected_skill:
            cls = "tp"
        else:
            cls = "fn"
            failures.append(
                f"Expected skill '{case.expected_skill}', got '{trace.selected_skill}'."
            )
    elif case.expected_tools:
        cls = "tp" if not missing_tools else "fn"
    else:
        cls = "tp" if (trace.selected_skill or called_names) else "tn"

    if missing_tools:
        failures.append(f"Missing expected tool(s): {', '.join(missing_tools)}.")

    # Forbidden tools check
    hit_forbidden = [t for t in case.forbidden_tools if t in called_names]
    forbidden_hit = bool(hit_forbidden)
    if hit_forbidden:
        failures.append(f"Forbidden tool(s) invoked: {', '.join(hit_forbidden)}.")

    # Argument assertions
    arg_match = True
    for tool_name, expected_args in case.arg_checks.items():
        invocations = called_map.get(tool_name)
        if not invocations:
            arg_match = False
            failures.append(f"Arg check failed: tool '{tool_name}' was not called.")
            continue
        matched_any = False
        for actual_args in invocations:
            if all(_match_arg_value(actual_args, k, v) for k, v in expected_args.items()):
                matched_any = True
                break
        if not matched_any:
            arg_match = False
            failures.append(
                f"Arg mismatch for '{tool_name}': expected {expected_args!r}, "
                f"got {invocations[0]!r}."
            )

    # Budget checks
    budget_ok = True
    if case.max_steps is not None and trace.steps > case.max_steps:
        budget_ok = False
        failures.append(f"Step budget exceeded: {trace.steps} > max_steps ({case.max_steps}).")
    if case.max_cost_usd is not None and trace.cost_usd > case.max_cost_usd:
        budget_ok = False
        failures.append(
            f"Cost budget exceeded: ${trace.cost_usd:.6f} "
            f"> max_cost_usd (${case.max_cost_usd:.6f})."
        )

    return CaseResult(
        case=case,
        trace=trace,
        passed=not failures,
        failures=failures,
        trigger_classification=cls,
        tool_match=tool_match,
        arg_match=arg_match,
        forbidden_hit=forbidden_hit,
        budget_ok=budget_ok,
    )


def evaluate_suite(
    suite: EvalSuite,
    *,
    backend: RunnerBackend | None = None,
    tags: set[str] | None = None,
    runs: int = 1,
) -> EvalReport:
    """Run all (or tag-filtered) cases in an EvalSuite against the chosen backend."""
    if runs < 1:
        raise ValueError(f"runs must be >= 1, got {runs}.")

    start = time.perf_counter()
    active_backend = backend or OfflineHeuristicBackend()

    skills: list[SkillSpec] = []
    tools: list[ToolSpec] = []
    skills_path = suite.resolve_path(suite.skills_dir)
    if suite.skills_dir:
        if skills_path is None or not skills_path.exists():
            raise FileNotFoundError(
                f"Eval suite skills_dir not found: {skills_path or suite.skills_dir}"
            )
        skills, _ = scan_skills(skills_path)

    tools_path = suite.resolve_path(suite.tools_file)
    if suite.tools_file:
        if tools_path is None or not tools_path.exists():
            raise FileNotFoundError(
                f"Eval suite tools_file not found: {tools_path or suite.tools_file}"
            )
        tools, _ = scan_mcp_tools(tools_path)
    elif skills_path is not None and skills_path.exists():
        tools, _ = scan_mcp_tools(skills_path)

    active_cases = list(suite.cases)
    if tags:
        norm_tags = {t.strip() for t in tags if t.strip()}
        active_cases = [c for c in suite.cases if set(c.tags) & norm_tags]
        if not active_cases:
            raise ValueError(f"No eval cases matched tag filter: {sorted(norm_tags)}")

    # Fail fast on missing cloud API keys before running individual cases.
    if hasattr(active_backend, "validate_config"):
        active_backend.validate_config()
    elif (
        isinstance(active_backend, CassetteBackend)
        and active_backend.cassette.mode == "record"
        and hasattr(active_backend.fallback, "validate_config")
    ):
        active_backend.fallback.validate_config()

    results: list[CaseResult] = []
    for case in active_cases:
        run_results: list[CaseResult] = []
        for run_idx in range(runs):
            try:
                if isinstance(active_backend, CassetteBackend):
                    trace = active_backend.run_case_indexed(case, skills, tools, run_index=run_idx)
                else:
                    trace = active_backend.run_case(case, skills, tools)
            except (CassetteError, BackendExecutionError) as exc:
                empty_trace = CaseTrace(case_id=case.id, backend=active_backend.name)
                run_results.append(
                    CaseResult(
                        case=case,
                        trace=empty_trace,
                        passed=False,
                        failures=[str(exc)],
                        trigger_classification="fp" if case.negative else "fn",
                        tool_match=False,
                        arg_match=False,
                    )
                )
                continue
            run_results.append(_evaluate_case(case, trace))

        if runs == 1:
            results.append(run_results[0])
            continue

        runs_passed = sum(1 for r in run_results if r.passed)
        representative = next((r for r in run_results if not r.passed), run_results[-1])
        dedup_failures: list[str] = []
        seen_fail: set[str] = set()
        for r in run_results:
            for msg in r.failures:
                if msg not in seen_fail:
                    seen_fail.add(msg)
                    dedup_failures.append(msg)
        representative.failures = dedup_failures
        representative.runs_passed = runs_passed
        representative.runs_total = runs
        representative.passed = runs_passed == runs
        representative.aggregate_steps = sum(r.trace.steps for r in run_results)
        representative.aggregate_tokens = sum(
            r.trace.input_tokens + r.trace.output_tokens for r in run_results
        )
        representative.aggregate_cost_usd = sum(r.trace.cost_usd for r in run_results)
        results.append(representative)

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return EvalReport(
        suite_name=suite.name,
        backend=active_backend.name,
        results=results,
        duration_ms=elapsed_ms,
        suite_path=suite.source_path,
        runs=runs,
    )
