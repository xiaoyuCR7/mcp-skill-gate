"""Tests for deterministic evaluator, offline heuristic router, and cassette backend."""

from __future__ import annotations

from pathlib import Path

from skill_eval_gate.cassette import Cassette
from skill_eval_gate.evaluator import (
    CaseTrace,
    CassetteBackend,
    OfflineHeuristicBackend,
    ToolCall,
    evaluate_suite,
)
from skill_eval_gate.models import SkillSpec, ToolSpec
from skill_eval_gate.spec import EvalCase, EvalSuite


class _StubBackend:
    name = "stub"

    def __init__(self, traces: dict[str, CaseTrace]) -> None:
        self._traces = traces

    def run_case(
        self,
        case: EvalCase,
        skills: list[SkillSpec],
        tools: list[ToolSpec],
    ) -> CaseTrace:
        return self._traces[case.id]


def test_evaluate_suite_computes_metrics_and_all_assertions() -> None:
    suite = EvalSuite(
        name="unit",
        cases=[
            EvalCase(
                id="tp-case",
                prompt="lookup invoice",
                expected_skill="invoice-extractor",
                expected_tools=["invoice_lookup"],
                arg_checks={"invoice_lookup": {"invoice_id": "INV-1"}},
                forbidden_tools=["delete_customer_records"],
                max_steps=3,
                max_cost_usd=0.01,
            ),
            EvalCase(
                id="tn-case",
                prompt="weather tomorrow",
                negative=True,
                forbidden_tools=["delete_customer_records"],
            ),
            EvalCase(
                id="fail-forbidden-and-budget",
                prompt="delete all",
                expected_skill="admin",
                forbidden_tools=["delete_customer_records"],
                max_steps=1,
                max_cost_usd=0.0001,
            ),
            EvalCase(
                id="fail-fp",
                prompt="random chat",
                negative=True,
            ),
        ],
    )
    backend = _StubBackend(
        {
            "tp-case": CaseTrace(
                case_id="tp-case",
                selected_skill="invoice-extractor",
                called_tools=[ToolCall(name="invoice_lookup", args={"invoice_id": "INV-1"})],
                steps=2,
                input_tokens=20,
                output_tokens=10,
                cost_usd=0.001,
            ),
            "tn-case": CaseTrace(case_id="tn-case", steps=1, input_tokens=10, output_tokens=5),
            "fail-forbidden-and-budget": CaseTrace(
                case_id="fail-forbidden-and-budget",
                selected_skill="other",
                called_tools=[ToolCall(name="delete_customer_records", args={})],
                steps=4,
                input_tokens=100,
                output_tokens=50,
                cost_usd=0.05,
            ),
            "fail-fp": CaseTrace(
                case_id="fail-fp",
                selected_skill="invoice-extractor",
                steps=1,
            ),
        }
    )
    report = evaluate_suite(suite, backend=backend)
    assert report.total_cases == 4
    assert report.passed_cases == 2
    assert report.failed_cases == 2
    assert report.should_fail() is True
    assert report.trigger_precision == 0.5
    assert report.trigger_recall == 0.5
    assert report.trigger_f1 == 0.5
    assert report.false_positive_rate == 0.5
    assert report.tool_accuracy == 1.0
    assert report.total_steps == 8
    assert report.total_tokens == 195


def test_arg_mismatch_and_missing_tool_failures() -> None:
    suite = EvalSuite(
        name="args",
        cases=[
            EvalCase(
                id="bad-arg",
                prompt="lookup INV-2",
                expected_tools=["invoice_lookup"],
                arg_checks={"invoice_lookup": {"invoice_id": "INV-2"}},
            ),
            EvalCase(
                id="uncalled-arg",
                prompt="lookup INV-3",
                arg_checks={"invoice_lookup": {"invoice_id": "INV-3"}},
            ),
        ],
    )
    backend = _StubBackend(
        {
            "bad-arg": CaseTrace(
                case_id="bad-arg",
                called_tools=[ToolCall(name="invoice_lookup", args={"invoice_id": "WRONG"})],
            ),
            "uncalled-arg": CaseTrace(case_id="uncalled-arg", called_tools=[]),
        }
    )
    report = evaluate_suite(suite, backend=backend)
    assert report.failed_cases == 2
    assert "Arg mismatch" in report.results[0].failures[0]
    assert "was not called" in report.results[1].failures[0]


def test_cassette_backend_record_then_strict_replay_roundtrip(tmp_path: Path) -> None:
    examples_eval = Path(__file__).resolve().parents[1] / "examples" / "eval_suite"
    from skill_eval_gate.spec import load_eval_suite

    suite = load_eval_suite(examples_eval / "skill-eval.yaml")
    cassette_path = tmp_path / "suite.jsonl"

    rec_backend = CassetteBackend(
        Cassette(cassette_path, mode="record"),
        fallback=OfflineHeuristicBackend(),
    )
    rec_report = evaluate_suite(suite, backend=rec_backend)
    assert rec_report.passed_cases == 4
    assert rec_report.failed_cases == 0

    replay_backend = CassetteBackend(Cassette(cassette_path, mode="strict"))
    replay_report = evaluate_suite(suite, backend=replay_backend)
    assert replay_report.passed_cases == 4
    assert replay_report.total_cost_usd == rec_report.total_cost_usd
    assert replay_report.backend == "cassette:strict"


def test_strict_cassette_miss_marks_case_failed(tmp_path: Path) -> None:
    suite = EvalSuite(name="miss", cases=[EvalCase(id="c1", prompt="hello")])
    backend = CassetteBackend(Cassette(tmp_path / "empty.jsonl", mode="strict"))
    report = evaluate_suite(suite, backend=backend)
    assert report.failed_cases == 1
    assert "No cassette entry" in report.results[0].failures[0]
