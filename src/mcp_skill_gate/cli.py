"""Command-line interface for mcp-skill-gate."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from mcp_skill_gate import __version__
from mcp_skill_gate.autofix import apply_safe_fixes
from mcp_skill_gate.cassette import Cassette, CassetteError
from mcp_skill_gate.config import STARTER_CONFIG_TEMPLATE, ConfigError, write_baseline
from mcp_skill_gate.demo import run_full_demo
from mcp_skill_gate.diff import diff_report_files
from mcp_skill_gate.evaluator import (
    CassetteBackend,
    OfflineHeuristicBackend,
    RunnerBackend,
    evaluate_suite,
)
from mcp_skill_gate.installed import installed_search_locations, run_installed_audit
from mcp_skill_gate.live_backends import (
    DEFAULT_ANTHROPIC_BASE_URL,
    DEFAULT_ANTHROPIC_MODEL,
    DEFAULT_OPENAI_BASE_URL,
    DEFAULT_OPENAI_MODEL,
    AnthropicCompatibleBackend,
    LiveBackendError,
    OpenAICompatibleBackend,
)
from mcp_skill_gate.live_probe import (
    DEFAULT_PROBE_TIMEOUT,
    LiveProbeError,
    parse_probe_stdio_command,
    probe_http_mcp,
    probe_stdio_mcp,
)
from mcp_skill_gate.reporters import (
    format_demo_html,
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
from mcp_skill_gate.rules import (
    CONFIDENCE_LEVELS,
    get_rule,
    list_rules,
    render_rules_markdown,
    render_rules_terminal,
    rule_help_uri,
)
from mcp_skill_gate.runner import run_layer0_audit, run_live_probe_audit
from mcp_skill_gate.spec import (
    STARTER_EVAL_SUITE_TEMPLATE,
    SpecValidationError,
    load_eval_suite,
)

_FORMAT_CHOICES = ("terminal", "json", "sarif", "html", "junit", "pr-comment")
_RULE_CATEGORIES = ("skill", "mcp", "conflict", "security", "budget")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-skill-gate",
        description=(
            "Linter and CI gate for Agent Skills (SKILL.md) and MCP servers: spec checks, "
            "security scanning, trigger-collision detection, token budgets, and offline "
            "eval regression gating."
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
        help="Run Layer 0 static, security, and token-budget checks on a path or installed agents.",
    )
    lint_parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Path to SKILL.md, MCP tool file, or directory (default: .).",
    )
    lint_parser.add_argument(
        "--installed",
        action="store_true",
        help="Audit locally installed Claude/Codex/Cursor skills and MCP client configs.",
    )
    lint_parser.add_argument(
        "--probe-stdio",
        default=None,
        help=(
            "Explicit opt-in: spawn a local stdio MCP server command and run read-only "
            "`tools/list` introspection (never calls tools)."
        ),
    )
    lint_parser.add_argument(
        "--probe-http",
        default=None,
        help=(
            "Explicit opt-in: connect to a Streamable HTTP MCP URL and run read-only "
            "`tools/list` introspection (never calls tools)."
        ),
    )
    lint_parser.add_argument(
        "--probe-timeout",
        type=float,
        default=None,
        help=(
            f"Wall-clock timeout in seconds for live MCP probe (default: {DEFAULT_PROBE_TIMEOUT})."
        ),
    )
    lint_parser.add_argument(
        "--probe-header-env",
        action="append",
        default=None,
        help=(
            "HTTP header read from an env var for --probe-http "
            "(format: HEADER=ENV_VAR, repeatable)."
        ),
    )
    lint_parser.add_argument(
        "--home",
        default=None,
        help=argparse.SUPPRESS,
    )
    lint_parser.add_argument(
        "--max-catalog-tokens",
        type=int,
        default=None,
        help="Fail with ERROR when estimated total catalog tokens exceed this budget.",
    )
    lint_parser.add_argument(
        "--config",
        help="Path to .mcp-skill-gate.yaml config file (auto-discovered at scan root if omitted).",
    )
    lint_parser.add_argument(
        "--baseline",
        help="Suppress known legacy findings listed in this baseline JSON file.",
    )
    lint_parser.add_argument(
        "--write-baseline",
        help="Write current findings' stable fingerprints to this baseline JSON file.",
    )
    lint_parser.add_argument(
        "--cross-server-collisions",
        action="store_true",
        default=None,
        help="Check trigger collisions and duplicate tool names across separate servers/packages.",
    )
    lint_parser.add_argument(
        "--no-cross-server-collisions",
        action="store_false",
        dest="cross_server_collisions",
        help="Override config and restrict collision/duplicate checks to each server scope.",
    )
    lint_parser.add_argument("--format", choices=_FORMAT_CHOICES, default="terminal")
    lint_parser.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    lint_parser.add_argument("--sarif", action="store_true", help="Shortcut for --format sarif.")
    lint_parser.add_argument("--output", help="Write primary report output to this file path.")
    lint_parser.add_argument("--html", help="Also write a standalone HTML report to this path.")
    lint_parser.add_argument(
        "--markdown",
        help="Also write a Markdown PR-comment/summary report to this path.",
    )
    lint_parser.add_argument(
        "--category",
        choices=_RULE_CATEGORIES,
        action="append",
        default=None,
        help=(
            "Only report findings in this category "
            "(repeatable: skill, mcp, conflict, security, budget)."
        ),
    )
    lint_parser.add_argument(
        "--min-severity",
        choices=("error", "warning", "info"),
        default=None,
        help="Hide findings below this severity level.",
    )
    lint_parser.add_argument(
        "--min-confidence",
        choices=CONFIDENCE_LEVELS,
        default=None,
        help="Hide findings below this confidence tier (high, medium, heuristic).",
    )
    lint_parser.add_argument(
        "--fail-on-confidence",
        choices=CONFIDENCE_LEVELS,
        default=None,
        help="Only fail CI on findings at or above this confidence tier.",
    )
    lint_parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "none"),
        default="error",
        help="Exit non-zero when findings reach this severity (default: error).",
    )
    lint_parser.add_argument(
        "--fail-on-empty",
        action="store_true",
        help="Exit non-zero if no skills, MCP tools, or MCP configs were found.",
    )
    lint_parser.add_argument(
        "--fix",
        action="store_true",
        help=(
            "Apply safe, deterministic auto-fixes "
            "(SKILL.md name, JSON null outputSchema, loose empty object schema)."
        ),
    )
    lint_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview --fix changes without modifying files.",
    )
    lint_parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # rules
    rules_parser = subparsers.add_parser(
        "rules",
        help="List and inspect built-in lint, security, collision, and token-budget rules.",
    )
    rules_parser.add_argument(
        "--category",
        choices=_RULE_CATEGORIES,
        default=None,
        help="Filter rules by category.",
    )
    rules_parser.add_argument(
        "--confidence",
        choices=CONFIDENCE_LEVELS,
        default=None,
        help="Filter rules by confidence tier (high, medium, heuristic).",
    )
    rules_parser.add_argument(
        "--format",
        choices=("terminal", "json", "markdown"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    rules_parser.add_argument(
        "--rule",
        default=None,
        help="Inspect a single rule by exact rule ID.",
    )
    rules_parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # eval
    eval_parser = subparsers.add_parser(
        "eval",
        help="Run a YAML eval suite deterministically via offline router or JSONL cassette.",
    )
    eval_parser.add_argument("suite", help="Path to skill-eval.yaml suite file.")
    eval_parser.add_argument("--cassette", help="Optional path to JSONL cassette file.")
    eval_parser.add_argument(
        "--mode",
        choices=("record", "update", "replay", "strict"),
        default=None,
        help="Cassette mode when --cassette is provided (default: replay).",
    )
    eval_parser.add_argument(
        "--provider",
        choices=("offline", "openai", "anthropic"),
        default="offline",
        help="Evaluation backend provider (default: offline).",
    )
    eval_parser.add_argument(
        "--model",
        help="Model name when using --provider openai or anthropic.",
    )
    eval_parser.add_argument(
        "--base-url",
        help="Custom API base URL for OpenAI/Anthropic-compatible endpoints.",
    )
    eval_parser.add_argument(
        "--api-key-env",
        help="Env var holding the API key (default: OPENAI_API_KEY / ANTHROPIC_API_KEY).",
    )
    eval_parser.add_argument(
        "--two-stage",
        action="store_true",
        help="Two-stage eval: inject selected SKILL.md body before MCP tool calling.",
    )
    eval_parser.add_argument(
        "--tag",
        action="append",
        default=None,
        help="Only run eval cases matching this tag (repeatable).",
    )
    eval_parser.add_argument(
        "--runs",
        type=int,
        default=1,
        help="Number of runs per case to compute pass@k and pass^k reliability (default: 1).",
    )
    eval_parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="HTTP timeout in seconds for live providers (default: 30.0).",
    )
    eval_parser.add_argument(
        "--input-cost-per-1m",
        type=float,
        default=None,
        help="Override input token price (USD per 1M tokens) for live providers.",
    )
    eval_parser.add_argument(
        "--output-cost-per-1m",
        type=float,
        default=None,
        help="Override output token price (USD per 1M tokens) for live providers.",
    )
    eval_parser.add_argument("--format", choices=_FORMAT_CHOICES, default="terminal")
    eval_parser.add_argument("--json", action="store_true", help="Shortcut for --format json.")
    eval_parser.add_argument("--sarif", action="store_true", help="Shortcut for --format sarif.")
    eval_parser.add_argument("--output", help="Write primary report output to this file path.")
    eval_parser.add_argument("--html", help="Also write a standalone HTML scorecard to this path.")
    eval_parser.add_argument(
        "--markdown",
        help="Also write a Markdown PR-comment/summary report to this path.",
    )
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
    diff_parser.add_argument("--sarif", action="store_true", help="Shortcut for --format sarif.")
    diff_parser.add_argument("--output", help="Write primary diff output to this file path.")
    diff_parser.add_argument(
        "--html", help="Also write a standalone HTML diff report to this path."
    )
    diff_parser.add_argument(
        "--markdown",
        help="Also write a Markdown PR-comment/summary report to this path.",
    )
    diff_parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit non-zero when verdict is REGRESSION.",
    )
    diff_parser.add_argument(
        "--fail-on",
        choices=("error", "warning"),
        default="error",
        help="Severity threshold for lint report diffs (default: error).",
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

    # init
    init_parser = subparsers.add_parser(
        "init",
        help="Scaffold a starter .mcp-skill-gate.yaml config or skill-eval.yaml suite.",
    )
    init_parser.add_argument(
        "--eval",
        action="store_true",
        help="Scaffold a starter skill-eval.yaml evaluation suite instead of config.",
    )
    init_parser.add_argument(
        "--output",
        default=None,
        help="Destination path (default: .mcp-skill-gate.yaml, or skill-eval.yaml with --eval).",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the destination file if it already exists.",
    )

    # version
    subparsers.add_parser("version", help="Print the installed mcp-skill-gate version.")

    return parser


def _build_eval_backend(args: argparse.Namespace) -> RunnerBackend:
    timeout = 30.0 if args.timeout is None else args.timeout
    if args.provider == "openai":
        return OpenAICompatibleBackend(
            model=args.model or DEFAULT_OPENAI_MODEL,
            base_url=args.base_url or DEFAULT_OPENAI_BASE_URL,
            api_key_env=args.api_key_env or "OPENAI_API_KEY",
            timeout=timeout,
            input_cost_per_1m=args.input_cost_per_1m,
            output_cost_per_1m=args.output_cost_per_1m,
            two_stage=args.two_stage,
        )
    if args.provider == "anthropic":
        return AnthropicCompatibleBackend(
            model=args.model or DEFAULT_ANTHROPIC_MODEL,
            base_url=args.base_url or DEFAULT_ANTHROPIC_BASE_URL,
            api_key_env=args.api_key_env or "ANTHROPIC_API_KEY",
            timeout=timeout,
            input_cost_per_1m=args.input_cost_per_1m,
            output_cost_per_1m=args.output_cost_per_1m,
            two_stage=args.two_stage,
        )
    return OfflineHeuristicBackend()


def _should_use_color(no_color: bool) -> bool:
    if no_color:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    return sys.stdout.isatty()


def _render_lint(
    report,
    fmt: str,
    *,
    no_color: bool,
    fail_on: str = "error",
    fail_on_confidence: str = "heuristic",
) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "sarif":
        return format_sarif(report)
    if fmt == "html":
        return format_html(report, fail_on=fail_on, fail_on_confidence=fail_on_confidence)
    if fmt == "junit":
        return format_junit(report, fail_on=fail_on, fail_on_confidence=fail_on_confidence)
    if fmt == "pr-comment":
        return format_pr_comment(report, fail_on=fail_on, fail_on_confidence=fail_on_confidence)
    return format_terminal(
        report,
        color=_should_use_color(no_color),
        fail_on=fail_on,
        fail_on_confidence=fail_on_confidence,
    )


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
    return format_eval_terminal(report, color=_should_use_color(no_color))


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
    return format_diff_terminal(report, color=_should_use_color(no_color))


def _write_output_file(path_str: str, content: str) -> None:
    out_path = Path(path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")


def _emit(rendered: str, output_path: str | None) -> None:
    if output_path:
        _write_output_file(output_path, rendered)
    else:
        print(rendered)


def _print_empty_scan_hint(*, installed: bool, target: str) -> None:
    """Explain on stderr why a lint run found nothing, instead of implying an all-clear."""
    if installed:
        print(
            "Note: no installed Agent Skills or MCP client configs were found. Searched:",
            file=sys.stderr,
        )
        for label in installed_search_locations():
            print(f"  - {label}", file=sys.stderr)
        print(
            "Tip: run `mcp-skill-gate lint <path>` to scan a specific project directory.",
            file=sys.stderr,
        )
    else:
        print(
            f"Note: no SKILL.md files or MCP tool definitions were found under `{target}`. "
            "Point lint at the directory containing your skills or MCP server, "
            "or try `mcp-skill-gate demo`.",
            file=sys.stderr,
        )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(f"mcp-skill-gate {__version__}")
        return 0

    if args.command == "rules":
        if args.rule:
            rule = get_rule(args.rule.strip().upper())
            if rule is None:
                print(f"Error: Unknown rule ID '{args.rule}'.", file=sys.stderr)
                return 2
            selected = [rule]
        else:
            selected = list_rules(category=args.category, confidence=args.confidence)

        if args.format == "json":
            payload = [
                {
                    "rule_id": r.rule_id,
                    "default_severity": r.default_severity.value,
                    "confidence": r.confidence,
                    "category": r.category,
                    "title": r.title,
                    "description": r.description,
                    "fix": r.fix,
                    "spec_ref": r.spec_ref,
                    "help_uri": rule_help_uri(r.rule_id),
                }
                for r in selected
            ]
            print(json.dumps(payload, indent=2))
        elif args.format == "markdown":
            print(render_rules_markdown(selected))
        else:
            use_color = _should_use_color(args.no_color)
            print(render_rules_terminal(selected, color=use_color))
        return 0

    if args.command == "init":
        default_name = "skill-eval.yaml" if args.eval else ".mcp-skill-gate.yaml"
        out_path = Path(args.output or default_name)
        if out_path.exists() and not args.force:
            print(
                f"Error: {out_path} already exists. Pass --force to overwrite.",
                file=sys.stderr,
            )
            return 2
        template = STARTER_EVAL_SUITE_TEMPLATE if args.eval else STARTER_CONFIG_TEMPLATE
        label = "eval suite" if args.eval else "config"
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(template, encoding="utf-8")
        except OSError as exc:
            print(f"Error: Failed to write {label} {out_path}: {exc}", file=sys.stderr)
            return 2
        print(f"Created starter {label}: {out_path}")
        return 0

    if args.command == "demo":
        try:
            bundle = run_full_demo()
        except (FileNotFoundError, SpecValidationError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.html:
            try:
                _write_output_file(
                    args.html,
                    format_demo_html(bundle.lint_report, bundle.eval_report, bundle.diff_report),
                )
            except OSError as exc:
                print(f"Error: Failed to write HTML report {args.html}: {exc}", file=sys.stderr)
                return 2

        if args.json:
            payload = {
                "tool": "mcp-skill-gate",
                "version": __version__,
                "summary": bundle.lint_report.summary(),
                "lint": bundle.lint_report.to_dict(),
                "eval": bundle.eval_report.to_dict(),
                "diff": bundle.diff_report.to_dict(),
            }
            print(json.dumps(payload, indent=2))
        else:
            use_color = _should_use_color(args.no_color)
            print(format_terminal(bundle.lint_report, color=use_color))
            print()
            print(format_eval_terminal(bundle.eval_report, color=use_color))
            print()
            print(format_diff_terminal(bundle.diff_report, color=use_color))
        return 0

    if args.command == "lint":
        has_probe_stdio = args.probe_stdio is not None
        has_probe_http = args.probe_http is not None
        is_probe = has_probe_stdio or has_probe_http
        target_arg = args.path if args.path is not None else "."
        if has_probe_stdio and has_probe_http:
            print("Error: Cannot combine --probe-stdio and --probe-http.", file=sys.stderr)
            return 2
        if is_probe and args.installed:
            print(
                "Error: Live probe flags cannot be combined with --installed.",
                file=sys.stderr,
            )
            return 2
        if is_probe and args.fix:
            print(
                "Error: Live probe flags cannot be combined with --fix.",
                file=sys.stderr,
            )
            return 2
        if args.probe_timeout is not None and not is_probe:
            print(
                "Error: --probe-timeout requires --probe-stdio or --probe-http.",
                file=sys.stderr,
            )
            return 2
        if args.probe_header_env and not has_probe_http:
            print(
                "Error: --probe-header-env requires --probe-http.",
                file=sys.stderr,
            )
            return 2
        if args.dry_run and not args.fix:
            print("Error: --dry-run can only be used with --fix.", file=sys.stderr)
            return 2
        if args.fix and args.installed:
            print("Error: --fix cannot be combined with --installed.", file=sys.stderr)
            return 2
        categories = set(args.category) if args.category else None
        probe_result = None
        probe_headers: dict[str, str] = {}
        if args.probe_header_env:
            for spec in args.probe_header_env:
                if "=" not in spec:
                    print(
                        "Error: Invalid --probe-header-env format; expected HEADER=ENV_VAR.",
                        file=sys.stderr,
                    )
                    return 2
                hdr_name, env_name = (part.strip() for part in spec.split("=", 1))
                if not hdr_name or not env_name:
                    print(
                        "Error: Invalid --probe-header-env format; expected HEADER=ENV_VAR.",
                        file=sys.stderr,
                    )
                    return 2
                env_val = os.environ.get(env_name)
                if not env_val:
                    print(
                        f"Error: Environment variable '{env_name}' for header "
                        f"'{hdr_name}' is not set or empty.",
                        file=sys.stderr,
                    )
                    return 2
                probe_headers[hdr_name] = env_val
        try:
            if is_probe:
                if args.path is not None and not Path(args.path).exists():
                    raise FileNotFoundError(f"Target path does not exist: {args.path}")
                eff_timeout = (
                    DEFAULT_PROBE_TIMEOUT if args.probe_timeout is None else args.probe_timeout
                )
                if has_probe_stdio:
                    cmd_parts = parse_probe_stdio_command(args.probe_stdio)
                    probe_result = probe_stdio_mcp(cmd_parts, timeout=eff_timeout)
                else:
                    probe_result = probe_http_mcp(
                        args.probe_http,
                        timeout=eff_timeout,
                        headers=probe_headers or None,
                    )
                report = run_live_probe_audit(
                    probe_result,
                    config_path=args.config,
                    baseline_path=args.baseline,
                    cross_server_collisions=args.cross_server_collisions,
                    max_catalog_tokens=args.max_catalog_tokens,
                    min_confidence=args.min_confidence,
                    categories=categories,
                    min_severity=args.min_severity,
                    static_target=args.path,
                )
            elif args.installed:
                home_path = Path(args.home) if args.home else None
                report = run_installed_audit(
                    home=home_path,
                    config_path=args.config,
                    baseline_path=args.baseline,
                    cross_server_collisions=args.cross_server_collisions,
                    max_catalog_tokens=args.max_catalog_tokens,
                    min_confidence=args.min_confidence,
                    categories=categories,
                    min_severity=args.min_severity,
                )
            else:
                report = run_layer0_audit(
                    target_arg,
                    config_path=args.config,
                    baseline_path=args.baseline,
                    cross_server_collisions=args.cross_server_collisions,
                    max_catalog_tokens=args.max_catalog_tokens,
                    min_confidence=args.min_confidence,
                    categories=categories,
                    min_severity=args.min_severity,
                )
                if args.fix:
                    fix_res = apply_safe_fixes(
                        Path(target_arg), report.findings, dry_run=args.dry_run
                    )
                    if fix_res.applied:
                        verb = "Would fix" if args.dry_run else "Fixed"
                        print(
                            f"{verb} {len(fix_res.applied)} issue(s) "
                            f"in {len(fix_res.files_modified)} file(s):",
                            file=sys.stderr,
                        )
                        for act in fix_res.applied:
                            print(
                                f"  - [{act.rule_id}] {act.path}: {act.description}",
                                file=sys.stderr,
                            )
                        if not args.dry_run:
                            report = run_layer0_audit(
                                target_arg,
                                config_path=args.config,
                                baseline_path=args.baseline,
                                cross_server_collisions=args.cross_server_collisions,
                                max_catalog_tokens=args.max_catalog_tokens,
                                min_confidence=args.min_confidence,
                                categories=categories,
                                min_severity=args.min_severity,
                            )
                    else:
                        print("No auto-fixable findings.", file=sys.stderr)
            if args.write_baseline:
                if args.baseline:
                    if probe_result is not None:
                        bl_report = run_live_probe_audit(
                            probe_result,
                            config_path=args.config,
                            baseline_path=None,
                            cross_server_collisions=args.cross_server_collisions,
                            max_catalog_tokens=args.max_catalog_tokens,
                            min_confidence=args.min_confidence,
                            categories=categories,
                            min_severity=args.min_severity,
                            static_target=args.path,
                        )
                    elif args.installed:
                        bl_report = run_installed_audit(
                            home=Path(args.home) if args.home else None,
                            config_path=args.config,
                            baseline_path=None,
                            cross_server_collisions=args.cross_server_collisions,
                            max_catalog_tokens=args.max_catalog_tokens,
                            min_confidence=args.min_confidence,
                            categories=categories,
                            min_severity=args.min_severity,
                        )
                    else:
                        bl_report = run_layer0_audit(
                            target_arg,
                            config_path=args.config,
                            baseline_path=None,
                            cross_server_collisions=args.cross_server_collisions,
                            max_catalog_tokens=args.max_catalog_tokens,
                            min_confidence=args.min_confidence,
                            categories=categories,
                            min_severity=args.min_severity,
                        )
                else:
                    bl_report = report
                bl_path = write_baseline(args.write_baseline, bl_report)
                bl_count = len(json.loads(bl_path.read_text(encoding="utf-8"))["fingerprints"])
                print(
                    f"Wrote baseline ({bl_count} finding(s)) to {bl_path}.",
                    file=sys.stderr,
                )
        except (FileNotFoundError, ConfigError, LiveProbeError, ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        eff_fail_conf = args.fail_on_confidence or report.default_fail_on_confidence
        fmt = "json" if args.json else ("sarif" if args.sarif else args.format)
        try:
            _emit(
                _render_lint(
                    report,
                    fmt,
                    no_color=args.no_color,
                    fail_on=args.fail_on,
                    fail_on_confidence=eff_fail_conf,
                ),
                args.output,
            )
            if args.html:
                _write_output_file(
                    args.html,
                    format_html(
                        report,
                        fail_on=args.fail_on,
                        fail_on_confidence=eff_fail_conf,
                    ),
                )
            if args.markdown:
                _write_output_file(
                    args.markdown,
                    format_pr_comment(
                        report,
                        fail_on=args.fail_on,
                        fail_on_confidence=eff_fail_conf,
                    ),
                )
        except OSError as exc:
            print(f"Error: Failed to write report output: {exc}", file=sys.stderr)
            return 2
        if report.is_empty_scan:
            if is_probe:
                print(
                    f"Note: live MCP probe returned 0 tools from {report.target}.",
                    file=sys.stderr,
                )
            else:
                _print_empty_scan_hint(installed=bool(args.installed), target=target_arg)
            if args.fail_on_empty:
                return 1
        if args.write_baseline and not args.baseline:
            return 0
        return 1 if report.should_fail(args.fail_on, min_confidence=eff_fail_conf) else 0

    if args.command == "eval":
        if args.mode is not None and not args.cassette:
            print("Error: --mode requires --cassette.", file=sys.stderr)
            return 2
        if args.provider == "offline":
            live_flags = [
                flag
                for flag, active in (
                    ("--model", bool(args.model)),
                    ("--base-url", bool(args.base_url)),
                    ("--api-key-env", bool(args.api_key_env)),
                    ("--two-stage", bool(args.two_stage)),
                    ("--timeout", args.timeout is not None),
                    ("--input-cost-per-1m", args.input_cost_per_1m is not None),
                    ("--output-cost-per-1m", args.output_cost_per_1m is not None),
                )
                if active
            ]
            if live_flags:
                print(
                    f"Error: {', '.join(live_flags)} requires --provider openai or anthropic.",
                    file=sys.stderr,
                )
                return 2
        tags = set(args.tag) if args.tag else None
        try:
            suite = load_eval_suite(args.suite)
            backend = _build_eval_backend(args)
            if args.cassette:
                cassette = Cassette(args.cassette, mode=args.mode or "replay")
                backend = CassetteBackend(cassette, fallback=backend)
            report = evaluate_suite(suite, backend=backend, tags=tags, runs=args.runs)
        except (
            FileNotFoundError,
            SpecValidationError,
            CassetteError,
            LiveBackendError,
            ValueError,
            OSError,
        ) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        fmt = "json" if args.json else ("sarif" if args.sarif else args.format)
        try:
            _emit(_render_eval(report, fmt, no_color=args.no_color), args.output)
            if args.html:
                _write_output_file(args.html, format_eval_html(report))
            if args.markdown:
                _write_output_file(args.markdown, format_eval_pr_comment(report))
        except OSError as exc:
            print(f"Error: Failed to write report output: {exc}", file=sys.stderr)
            return 2
        return 1 if (args.fail_on_failure and report.should_fail()) else 0

    if args.command == "diff":
        try:
            report = diff_report_files(
                args.baseline,
                args.candidate,
                max_cost_delta_pct=args.max_cost_delta_pct,
                fail_on=args.fail_on,
            )
        except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        fmt = "json" if args.json else ("sarif" if args.sarif else args.format)
        try:
            _emit(_render_diff(report, fmt, no_color=args.no_color), args.output)
            if args.html:
                _write_output_file(args.html, format_diff_html(report))
            if args.markdown:
                _write_output_file(args.markdown, format_diff_pr_comment(report))
        except OSError as exc:
            print(f"Error: Failed to write report output: {exc}", file=sys.stderr)
            return 2
        return 1 if report.should_fail(fail_on_regression=args.fail_on_regression) else 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
