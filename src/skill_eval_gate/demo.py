"""Zero-API-key 5-second Layer 0 demo using bundled sample fixtures."""

from __future__ import annotations

from pathlib import Path

from skill_eval_gate.models import Report
from skill_eval_gate.runner import run_layer0_audit


def get_demo_fixtures_dir() -> Path:
    """Locate the bundled `examples/demo_skills` directory."""
    repo_root = Path(__file__).resolve().parents[2]
    candidate = repo_root / "examples" / "demo_skills"
    if candidate.is_dir():
        return candidate
    raise FileNotFoundError(
        f"Demo fixtures directory not found at {candidate}. "
        "Pass an explicit path to `skill-eval-gate lint <path>`."
    )


def run_demo() -> Report:
    """Execute the built-in Layer 0 static audit demo."""
    return run_layer0_audit(get_demo_fixtures_dir())
