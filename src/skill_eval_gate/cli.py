"""Command-line interface for skill-eval-gate."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from skill_eval_gate import __version__
from skill_eval_gate.cassette import Cassette, CassetteError
from skill_eval_gate.demo import run_full_demo
from skill_eval_gate.diff import diff_report_files
from skill_eval_gate.evaluator import CassetteBackend, OfflineHeuristicBackend, evaluate_suite
from skill_eval_gate.reporters import (
    format_diff_html,
    format_diff_json,
    format_diff_junit,
    format_diff_pr_comment,
    format_diff_sarif,
    format_diff_terminal,
    format_eval_html,
    format_eval_json,
    format_eval_junit,
    format_eval_pr_comment,
    format_eval_sarif,
    format_eval_terminal,
    format_html,
    format_json,
    format_junit,
    format_pr_comment,
    format_sarif,
    format_terminal,
)
from skill_eval_gate.runner import run_layer0_audit
from skill_eval_gate.spec import SpecValidationError, load_eval_suite

_FORMAT_CHOICES = ("terminal", "json", "sarif", "html", "junit", "pr-comment")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-eval-gate",
        description=(
            "Zero-config static lint, trigger-conflict detector, deterministic eval replay, "
            "and regression gate for MCP Servers and SKILL.md Agent Skills."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # lint
    lint_parser = subparsers.add_parser(
        "lint",
        help="Run Layer 0 static checks on a directory or file.",
    )
    lint_parser.add_argument("path", help="Path to SKILL.md, MCP tool file, or directory.")
    lint_parser.add_argument("--format", choices=_FORMAT_CHOICES, default="terminal")
    lint_parser.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    lint_parser.add_argument("--sarif", action="store_true", help="Shortcut for --format sarif.")
    lint_parser.add_argument("--output", help="Write primary report output to this file path.")
    lint_parser.add_argument("--html", help="Also write a standalone HTML report to this path.")
    lint_parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "none"),
        default="error",
        help="Exit non-zero when findings reach this severity (default: error).",
    )
    lint_parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # eval
    eval_parser = subparsers.add_parser(
        "eval",
        help="Run a YAML eval suite deterministically via offline router or JSONL cassette.",
    )
    eval_parser.add_argument("suite", help="Path to skill-eval.yaml suite file.")
    eval_parser.add_argument("--cassette", help="Optional path to JSONL cassette file.")
    eval_parser.add_argument(
        "--mode",
        choices=("record", "replay", "strict"),
        default="replay",
        help="Cassette mode when --cassette is provided (default: replay).",
    )
    eval_parser.add_argument("--format", choices=_FORMAT_CHOICES, default="terminal")
    eval_parser.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    eval_parser.add_argument("--output", help="Write primary report output to this file path.")
    eval_parser.add_argument("--html", help="Also write a standalone HTML scorecard to this path.")
    eval_parser.add_argument(
        "--fail-on-failure",
        action="store_true",
        help="Exit non-zero when one or more eval cases fail.",
    )
    eval_parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # diff
    diff_parser = subparsers.add_parser(
        "diff",
        help="Compare baseline.json vs candidate.json eval or lint reports.",
    )
    diff_parser.add_argument("baseline", help="Path to baseline JSON report.")
    diff_parser.add_argument("candidate", help="Path to candidate JSON report.")
    diff_parser.add_argument("--format", choices=_FORMAT_CHOICES, default="terminal")
    diff_parser.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    diff_parser.add_argument("--output", help="Write primary diff output to this file path.")
    diff_parser.add_argument(
        "--html", help="Also write a standalone HTML diff report to this path."
    )
    diff_parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit non-zero when verdict is REGRESSION.",
    )
    diff_parser.add_argument(
        "--max-cost-delta-pct",
        type=float,
        default=None,
        help="Flag REGRESSION when candidate cost exceeds baseline by more than this %%.",
    )
    diff_parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # demo
    demo_parser = subparsers.add_parser(
        "demo",
        help="Run the built-in zero-API-key demo (lint + eval + regression diff).",
    )
    demo_parser.add_argument("--json", action="store_true", help="Output combined JSON.")
    demo_parser.add_argument("--html", help="Write a standalone HTML report to this path.")
    demo_parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # version
    subparsers.add_parser("version", help="Print the installed skill-eval-gate version.")

    return parser


def _render_lint(report, fmt: str, *, no_color: bool) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "sarif":
        return format_sarif(report)
    if fmt == "html":
        return format_html(report)
    if fmt == "junit":
        return format_junit(report)
    if fmt == "pr-comment":
        return format_pr_comment(report)
    return format_terminal(report, color=(not no_color) and sys.stdout.isatty())


def _render_eval(report, fmt: str, *, no_color: bool) -> str:
    if fmt == "json":
        return format_eval_json(report)
    if fmt == "sarif":
        return format_eval_sarif(report)
    if fmt == "html":
        return format_eval_html(report)
    if fmt == "junit":
        return format_eval_junit(report)
    if fmt == "pr-comment":
        return format_eval_pr_comment(report)
    return format_eval_terminal(report, color=(not no_color) and sys.stdout.isatty())


def _render_diff(report, fmt: str, *, no_color: bool) -> str:
    if fmt == "json":
        return format_diff_json(report)
    if fmt == "sarif":
        return format_diff_sarif(report)
    if fmt == "html":
        return format_diff_html(report)
    if fmt == "junit":
        return format_diff_junit(report)
    if fmt == "pr-comment":
        return format_diff_pr_comment(report)
    return format_diff_terminal(report, color=(not no_color) and sys.stdout.isatty())


def _emit(rendered: str, output_path: str | None) -> None:
    if output_path:
        Path(output_path).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(f"skill-eval-gate {__version__}")
        return 0

    if args.command == "demo":
        try:
            bundle = run_full_demo()
        except (FileNotFoundError, SpecValidationError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.html:
            Path(args.html).write_text(format_html(bundle.lint_report), encoding="utf-8")

        if args.json:
            payload = {
                "tool": "skill-eval-gate",
                "version": __version__,
                "summary": bundle.lint_report.summary(),
                "lint": bundle.lint_report.to_dict(),
                "eval": bundle.eval_report.to_dict(),
                "diff": bundle.diff_report.to_dict(),
            }
            print(json.dumps(payload, indent=2))
        else:
            use_color = (not args.no_color) and sys.stdout.isatty()
            print(format_terminal(bundle.lint_report, color=use_color))
            print()
            print(format_eval_terminal(bundle.eval_report, color=use_color))
            print()
            print(format_diff_terminal(bundle.diff_report, color=use_color))
        return 0

    if args.command == "lint":
        try:
            report = run_layer0_audit(args.path)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        fmt = "json" if args.json else ("sarif" if args.sarif else args.format)
        _emit(_render_lint(report, fmt, no_color=args.no_color), args.output)
        if args.html:
            Path(args.html).write_text(format_html(report), encoding="utf-8")
        return 1 if report.should_fail(args.fail_on) else 0

    if args.command == "eval":
        try:
            suite = load_eval_suite(args.suite)
            backend = OfflineHeuristicBackend()
            if args.cassette:
                cassette = Cassette(args.cassette, mode=args.mode)
                backend = CassetteBackend(cassette, fallback=backend)
            report = evaluate_suite(suite, backend=backend)
        except (FileNotFoundError, SpecValidationError, CassetteError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        fmt = "json" if args.json else args.format
        _emit(_render_eval(report, fmt, no_color=args.no_color), args.output)
        if args.html:
            Path(args.html).write_text(format_eval_html(report), encoding="utf-8")
        return 1 if (args.fail_on_failure and report.should_fail()) else 0

    if args.command == "diff":
        try:
            report = diff_report_files(
                args.baseline,
                args.candidate,
                max_cost_delta_pct=args.max_cost_delta_pct,
            )
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        fmt = "json" if args.json else args.format
        _emit(_render_diff(report, fmt, no_color=args.no_color), args.output)
        if args.html:
            Path(args.html).write_text(format_diff_html(report), encoding="utf-8")
        return 1 if report.should_fail(fail_on_regression=args.fail_on_regression) else 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
