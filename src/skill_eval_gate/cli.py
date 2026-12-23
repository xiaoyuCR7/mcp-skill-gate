"""Command-line interface for skill-eval-gate."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from skill_eval_gate import __version__
from skill_eval_gate.demo import run_demo
from skill_eval_gate.reporters import (
    format_html,
    format_json,
    format_junit,
    format_sarif,
    format_terminal,
)
from skill_eval_gate.runner import run_layer0_audit


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-eval-gate",
        description=(
            "Zero-config static lint, trigger-conflict detector, and regression gate "
            "for MCP Servers and SKILL.md Agent Skills."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    lint_parser = subparsers.add_parser(
        "lint",
        help="Run Layer 0 static checks on a directory or file.",
    )
    lint_parser.add_argument("path", help="Path to SKILL.md, MCP tool file, or directory.")
    lint_parser.add_argument(
        "--format",
        choices=("terminal", "json", "sarif", "html", "junit"),
        default="terminal",
        help="Primary output format (default: terminal).",
    )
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

    demo_parser = subparsers.add_parser(
        "demo",
        help="Run the built-in zero-API-key Layer 0 demo.",
    )
    demo_parser.add_argument("--json", action="store_true", help="Output JSON instead of terminal.")
    demo_parser.add_argument("--html", help="Write a standalone HTML report to this path.")
    demo_parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    return parser


def _render_report(report, fmt: str, *, no_color: bool) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "sarif":
        return format_sarif(report)
    if fmt == "html":
        return format_html(report)
    if fmt == "junit":
        return format_junit(report)
    use_color = (not no_color) and sys.stdout.isatty()
    return format_terminal(report, color=use_color)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        try:
            report = run_demo()
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if args.html:
            Path(args.html).write_text(format_html(report), encoding="utf-8")
        fmt = "json" if args.json else "terminal"
        print(_render_report(report, fmt, no_color=args.no_color))
        return 0

    if args.command == "lint":
        try:
            report = run_layer0_audit(args.path)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        fmt = args.format
        if args.json:
            fmt = "json"
        elif args.sarif:
            fmt = "sarif"

        rendered = _render_report(report, fmt, no_color=args.no_color)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            print(rendered)

        if args.html:
            Path(args.html).write_text(format_html(report), encoding="utf-8")

        return 1 if report.should_fail(args.fail_on) else 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
