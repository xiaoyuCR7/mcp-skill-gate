"""CLI and reporter format smoke tests covering all v0.1.0 formats and schemas."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from mcp_skill_gate._version import __version__
from mcp_skill_gate.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]
EVAL_DIR = REPO_ROOT / "examples" / "eval_suite"
DEMO_SKILLS = REPO_ROOT / "examples" / "demo_skills"


def test_cli_version_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    assert __version__ in capsys.readouterr().out


@pytest.mark.parametrize("fmt", ["terminal", "json", "sarif", "html", "junit", "pr-comment"])
def test_cli_lint_all_formats_produce_valid_output(
    fmt: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(["lint", str(DEMO_SKILLS), "--format", fmt, "--fail-on", "none", "--no-color"])
    assert rc == 0
    out = capsys.readouterr().out
    assert out.strip()
    if fmt == "json":
        data = json.loads(out)
        assert data["layer"] == 0
    elif fmt == "sarif":
        data = json.loads(out)
        assert data["version"] == "2.1.0"
        assert data["runs"][0]["tool"]["driver"]["name"] == "mcp-skill-gate"
    elif fmt == "junit":
        root = ET.fromstring(out)
        assert root.tag == "testsuite"
    elif fmt == "html":
        assert "<script" not in out.lower()
        assert "cdn" not in out.lower()
        assert "prefers-color-scheme: dark" in out
        assert "<svg" in out
    elif fmt == "pr-comment":
        assert "## mcp-skill-gate Layer 0 Audit:" in out


@pytest.mark.parametrize("fmt", ["terminal", "json", "sarif", "html", "junit", "pr-comment"])
def test_cli_eval_all_formats_produce_valid_output(
    fmt: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(["eval", str(EVAL_DIR / "skill-eval.yaml"), "--format", fmt, "--no-color"])
    assert rc == 0
    out = capsys.readouterr().out
    if fmt == "json":
        data = json.loads(out)
        assert data["kind"] == "eval"
        assert data["summary"]["passed_cases"] == 4
    elif fmt == "sarif":
        assert json.loads(out)["version"] == "2.1.0"
    elif fmt == "junit":
        assert ET.fromstring(out).tag == "testsuite"
    elif fmt == "html":
        assert "<script" not in out.lower()
        assert "prefers-color-scheme: dark" in out
    elif fmt == "pr-comment":
        assert "## mcp-skill-gate Eval Suite" in out


@pytest.mark.parametrize("fmt", ["terminal", "json", "sarif", "html", "junit", "pr-comment"])
def test_cli_diff_all_formats_produce_valid_output(
    fmt: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(
        [
            "diff",
            str(EVAL_DIR / "baseline.json"),
            str(EVAL_DIR / "candidate.json"),
            "--max-cost-delta-pct",
            "20",
            "--format",
            fmt,
            "--no-color",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    if fmt == "json":
        data = json.loads(out)
        assert data["verdict"] == "REGRESSION"
    elif fmt == "sarif":
        assert json.loads(out)["runs"][0]["results"][0]["ruleId"] == "EVAL_REGRESSION"
    elif fmt == "junit":
        root = ET.fromstring(out)
        assert root.attrib["failures"] == "1"
    elif fmt == "html":
        assert "<script" not in out.lower()
        assert "prefers-color-scheme: dark" in out
    elif fmt == "pr-comment":
        assert "**REGRESSION**" in out


def test_cli_diff_fail_on_regression_returns_exit_1() -> None:
    rc = main(
        [
            "diff",
            str(EVAL_DIR / "baseline.json"),
            str(EVAL_DIR / "candidate.json"),
            "--fail-on-regression",
            "--no-color",
        ]
    )
    assert rc == 1


def test_cli_demo_json_contains_lint_eval_and_diff(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(("lint", "eval", "diff")).issubset(data.keys())
    assert data["eval"]["summary"]["passed_cases"] == 4
    assert data["diff"]["verdict"] == "REGRESSION"
