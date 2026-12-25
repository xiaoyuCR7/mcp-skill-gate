"""Zero-API-key <1s demo running Layer 0 static lint, eval suite, and regression diff."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from mcp_skill_gate.config import GateConfig
from mcp_skill_gate.diff import DiffReport, diff_report_files
from mcp_skill_gate.evaluator import EvalReport, evaluate_suite
from mcp_skill_gate.models import Report
from mcp_skill_gate.runner import run_layer0_audit
from mcp_skill_gate.spec import load_eval_suite


@dataclass(slots=True)
class DemoBundle:
    """Combined output of the zero-API-key demo."""

    lint_report: Report
    eval_report: EvalReport
    diff_report: DiffReport


def get_examples_dir() -> Path:
    """Locate the bundled demo fixtures directory (package `_demo_data` or repo `examples`)."""
    bundled = Path(__file__).resolve().parent / "_demo_data"
    if bundled.is_dir():
        return bundled
    repo_root = Path(__file__).resolve().parents[2]
    candidate = repo_root / "examples"
    if candidate.is_dir():
        return candidate
    raise FileNotFoundError(
        f"Demo fixtures directory not found at {bundled} or {candidate}."
    )


def get_demo_fixtures_dir() -> Path:
    """Locate the bundled `examples/demo_skills` directory."""
    candidate = get_examples_dir() / "demo_skills"
    if candidate.is_dir():
        return candidate
    raise FileNotFoundError(
        f"Demo fixtures directory not found at {candidate}. "
        "Pass an explicit path to `mcp-skill-gate lint <path>`."
    )


def get_demo_eval_suite_dir() -> Path:
    """Locate the bundled `examples/eval_suite` directory."""
    candidate = get_examples_dir() / "eval_suite"
    if candidate.is_dir():
        return candidate
    raise FileNotFoundError(f"Demo eval suite directory not found at {candidate}.")


def run_demo() -> Report:
    """Execute the built-in Layer 0 static audit demo."""
    report = run_layer0_audit(get_demo_fixtures_dir(), config=GateConfig())
    report.target = "demo (bundled fixtures)"
    return report


def run_full_demo() -> DemoBundle:
    """Run Layer 0 lint + sample eval suite + baseline-vs-candidate regression diff."""
    lint_report = run_demo()
    eval_dir = get_demo_eval_suite_dir()
    suite = load_eval_suite(eval_dir / "skill-eval.yaml")
    eval_report = evaluate_suite(suite)
    eval_report.suite_path = "demo/skill-eval.yaml"
    diff_report = diff_report_files(
        eval_dir / "baseline.json",
        eval_dir / "candidate.json",
        max_cost_delta_pct=20.0,
    )
    return DemoBundle(
        lint_report=lint_report,
        eval_report=eval_report,
        diff_report=diff_report,
    )
