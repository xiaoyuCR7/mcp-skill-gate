"""Comprehensive regression tests for Round 1 P0 + P1 audit fixes."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

from mcp_skill_gate import __version__
from mcp_skill_gate.cassette import Cassette
from mcp_skill_gate.cli import main
from mcp_skill_gate.config import (
    ConfigError,
    finding_fingerprint,
    load_config,
    path_is_ignored,
    resolve_server_scope,
)
from mcp_skill_gate.conflict import detect_collisions, tokenize
from mcp_skill_gate.diff import diff_eval_reports, diff_lint_reports
from mcp_skill_gate.evaluator import (
    CaseTrace,
    CassetteBackend,
    EvalReport,
    OfflineHeuristicBackend,
    evaluate_suite,
)
from mcp_skill_gate.live_backends import (
    DEFAULT_ANTHROPIC_MODEL,
    AnthropicCompatibleBackend,
    OpenAICompatibleBackend,
    estimate_cost_usd,
)
from mcp_skill_gate.mcp_scanner import scan_mcp_tools
from mcp_skill_gate.models import Finding, Report, Severity, SkillSpec
from mcp_skill_gate.reporters import (
    format_eval_sarif,
    format_html,
    format_pr_comment,
    format_sarif,
    format_terminal,
)
from mcp_skill_gate.runner import run_layer0_audit
from mcp_skill_gate.skill_scanner import scan_skills
from mcp_skill_gate.spec import EvalCase, EvalSuite
from mcp_skill_gate.ts_mcp_scanner import extract_ts_tools

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_version_single_source_of_truth() -> None:
    import importlib.metadata

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "version" not in pyproject["project"]
    assert "version" in pyproject["project"]["dynamic"]
    assert pyproject["tool"]["hatch"]["version"]["path"] == "src/mcp_skill_gate/_version.py"
    assert importlib.metadata.version("mcp-skill-gate") == __version__
    rep = Report(target="x")
    assert rep.to_dict()["version"] == __version__
    assert json.loads(format_sarif(rep))["runs"][0]["tool"]["driver"]["version"] == __version__
    assert f"v{__version__}" in format_html(rep)
    eval_rep = EvalReport(suite_name="s", backend="b", suite_path="suites/s.yaml")
    assert eval_rep.to_dict()["version"] == __version__


def test_bundled_demo_data_matches_examples_and_runs_isolated(tmp_path: Path) -> None:
    bundled = REPO_ROOT / "src" / "mcp_skill_gate" / "_demo_data"
    examples = REPO_ROOT / "examples"
    for sub in ("demo_skills", "eval_suite"):
        b_files = sorted(
            p.relative_to(bundled)
            for p in (bundled / sub).rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
        )
        e_files = sorted(
            p.relative_to(examples)
            for p in (examples / sub).rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
        )
        assert b_files == e_files
        for rel in b_files:
            assert (bundled / rel).read_bytes() == (examples / rel).read_bytes()

    isolated_root = tmp_path / "pkg_only"
    isolated_root.mkdir()
    shutil.copytree(REPO_ROOT / "src" / "mcp_skill_gate", isolated_root / "mcp_skill_gate")
    env = os.environ.copy()
    pp_entries = [str(isolated_root)]
    if "/usr/lib/python3/dist-packages" not in env.get("PYTHONPATH", ""):
        pp_entries.append("/usr/lib/python3/dist-packages")
    if env.get("PYTHONPATH"):
        pp_entries.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(pp_entries)
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_skill_gate", "demo", "--json"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["eval"]["summary"]["passed_cases"] == 4


def test_dot_prefixed_paths_and_glob_patterns(tmp_path: Path) -> None:
    assert path_is_ignored(".claude/skills/a/SKILL.md", ["claude/**"]) is False
    assert path_is_ignored(".claude/skills/a/SKILL.md", [".claude/**"]) is True
    assert path_is_ignored(".agents/skills/a/SKILL.md", [".agents/skills/**"]) is True
    assert path_is_ignored("vendor/a.py", ["**/vendor/**"]) is True
    assert path_is_ignored("pkg/vendor/a.py", ["**/vendor/**"]) is True

    claude_dir = tmp_path / ".claude" / "skills" / "my-plugin"
    claude_dir.mkdir(parents=True)
    (claude_dir / "package.json").write_text('{"name":"my-plugin"}', encoding="utf-8")
    scope = resolve_server_scope(".claude/skills/my-plugin/server.py", tmp_path, kind="tool")
    assert scope == ".claude/skills/my-plugin"

    examples_dir = tmp_path / "examples"
    examples_dir.mkdir()
    assert resolve_server_scope("examples/tools.json", tmp_path, kind="tool") == (
        "examples/tools.json"
    )


def test_config_rejects_unknown_keys_and_inverted_thresholds(tmp_path: Path) -> None:
    bad_key = tmp_path / "bad_key.yaml"
    bad_key.write_text("ignored_rules:\n  - FOO\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Unknown config key"):
        load_config(bad_key)

    bad_thresh = tmp_path / "bad_thresh.yaml"
    bad_thresh.write_text(
        "collision_threshold:\n  moderate_jaccard: 0.8\n  high_jaccard: 0.5\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="must be <="):
        load_config(bad_thresh)


def test_ignore_paths_before_duplicate_check_and_ignore_collision_rules(tmp_path: Path) -> None:
    prod = tmp_path / "server.py"
    prod.write_text(
        "@mcp.tool()\ndef greet_user(name: str) -> str:\n"
        '    """Greet a customer by full name cleanly."""\n    return name\n',
        encoding="utf-8",
    )
    ignored = tmp_path / "vendor"
    ignored.mkdir()
    (ignored / "dup.py").write_text(
        "@mcp.tool()\ndef greet_user(name: str) -> str:\n"
        '    """Greet a customer by full name cleanly."""\n    return name\n',
        encoding="utf-8",
    )
    (tmp_path / ".mcp-skill-gate.yaml").write_text(
        'ignore_paths:\n  - "vendor/**"\n',
        encoding="utf-8",
    )
    report = run_layer0_audit(tmp_path)
    assert not any(f.rule_id == "MCP_DUPLICATE_TOOL_NAME" for f in report.findings)
    assert len(report.tools) == 1

    # Ignoring collision rules must also clear report.collisions
    col_dir = tmp_path / "cols"
    col_dir.mkdir()
    for dname in ("alpha", "beta"):
        sd = col_dir / dname
        sd.mkdir()
        (sd / "SKILL.md").write_text(
            f"---\nname: {dname}\n"
            "description: Edit, merge, split, and annotate PDF documents and reports. "
            "Do not use for audio.\n---\nBody\n",
            encoding="utf-8",
        )
    before = run_layer0_audit(col_dir)
    assert len(before.collisions) == 1
    (col_dir / ".mcp-skill-gate.yaml").write_text(
        "ignore_rules:\n  - COLLISION_HIGH\n  - COLLISION_MODERATE\n",
        encoding="utf-8",
    )
    after = run_layer0_audit(col_dir)
    assert after.collisions == []


def test_fingerprints_and_lint_diff_distinguish_sibling_findings() -> None:
    p1 = Finding(
        "MCP_UNTYPED_SCHEMA",
        Severity.WARNING,
        "mcp",
        "Tool `foo` parameter `a` lacks an explicit type annotation.",
        "server.py",
        line=10,
        target="foo",
        metadata={"detail_key": "a"},
    )
    p2 = Finding(
        "MCP_UNTYPED_SCHEMA",
        Severity.WARNING,
        "mcp",
        "Tool `foo` parameter `b` lacks an explicit type annotation.",
        "server.py",
        line=10,
        target="foo",
        metadata={"detail_key": "b"},
    )
    p1_moved = Finding(
        "MCP_UNTYPED_SCHEMA",
        Severity.WARNING,
        "mcp",
        "Tool `foo` parameter `a` lacks an explicit type annotation.",
        "server.py",
        line=99,
        target="foo",
        metadata={"detail_key": "a"},
    )
    assert finding_fingerprint(p1) != finding_fingerprint(p2)
    assert finding_fingerprint(p1) == finding_fingerprint(p1_moved)

    b1 = Finding(
        "SKILL_BROKEN_LINK",
        Severity.ERROR,
        "skill",
        "Broken relative link `a.md`.",
        "s/SKILL.md",
        target="s",
        metadata={"detail_key": "a.md"},
    )
    b2 = Finding(
        "SKILL_BROKEN_LINK",
        Severity.ERROR,
        "skill",
        "Broken relative link `b.md`.",
        "s/SKILL.md",
        target="s",
        metadata={"detail_key": "b.md"},
    )
    assert finding_fingerprint(b1) != finding_fingerprint(b2)

    base = {"layer": 0, "summary": {"errors": 1}, "findings": [b1.to_dict()]}
    cand = {"layer": 0, "summary": {"errors": 2}, "findings": [b1.to_dict(), b2.to_dict()]}
    diff = diff_lint_reports(base, cand)
    assert diff.verdict == "REGRESSION"
    assert len(diff.new_failures) == 1


def test_python_mcp_scanner_fixes(tmp_path: Path) -> None:
    srv = tmp_path / "server.py"
    srv.write_text(
        '''
"""We migrated away from SseServerTransport to Streamable HTTP."""
# SseServerTransport is no longer used here.

@mcp.tool()
def rag_retrieval(items: list[str], meta: dict[str, int], ctx_arg: Context[str]) -> dict:
    """Retrieve relevant documents from the knowledge base."""
    return {}

@mcp.tool()
def dropdown_select(choice: str, *, confirm: bool = False) -> str:
    """Select an option from a UI dropdown menu."""
    return choice

@mcp.tool()
def swipe_card(card_id: str) -> str:
    """Swipe a card item in the review queue."""
    return card_id

@mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": True})
def bad_dict_ann(target: str) -> str:
    """Inspect a record with conflicting annotation hints."""
    return target

@mcp.tool(annotations=ToolAnnotations(destructiveHint=True))
def risky_ctor_ann(target: str) -> str:
    """Run an operation annotated as destructive immediately."""
    return target

@mcp.tool()
def delete_item(item_id: str, *, confirm: bool = False) -> str:
    """Delete an item from storage."""
    return item_id

def list_tools():
    return [
        types.Tool(
            name="low_level_fetch",
            description="Fetch structured metrics from the monitoring backend.",
            inputSchema={"type": "object", "properties": {"metric": {"type": "string"}}},
        )
    ]
''',
        encoding="utf-8",
    )
    tools, findings = scan_mcp_tools(tmp_path)
    by_name = {t.name: t for t in tools}
    assert "low_level_fetch" in by_name
    assert by_name["rag_retrieval"].input_schema is not None
    props = by_name["rag_retrieval"].input_schema["properties"]
    assert props["items"]["type"] == "array"
    assert props["meta"]["type"] == "object"
    assert "ctx_arg" not in props

    assert "confirm" in by_name["delete_item"].input_schema["properties"]
    assert by_name["bad_dict_ann"].annotations == {
        "readOnlyHint": True,
        "destructiveHint": True,
    }
    assert by_name["risky_ctor_ann"].annotations == {"destructiveHint": True}

    risky_targets = {f.target for f in findings if f.rule_id == "MCP_RISKY_TOOL_NO_GUARDRAIL"}
    assert "rag_retrieval" not in risky_targets
    assert "dropdown_select" not in risky_targets
    assert "swipe_card" not in risky_targets
    assert "delete_item" not in risky_targets
    assert "risky_ctor_ann" in risky_targets
    assert "bad_dict_ann" in risky_targets

    assert any(
        f.rule_id == "MCP_CONFLICTING_ANNOTATIONS" and f.target == "bad_dict_ann" for f in findings
    )
    assert not any(f.rule_id == "MCP_DEPRECATED_SSE_TRANSPORT" for f in findings)


def test_ts_scanner_fixes(tmp_path: Path) -> None:
    ts_file = tmp_path / "server.ts"
    ts_file.write_text(
        """
// Replaced SSEServerTransport with StreamableHTTPServerTransport
/* Old import: SSEServerTransport */
const TOOLS = [
  {
    name: "const_tool",
    description: "Loaded via const TOOLS array in ListToolsRequestSchema.",
    inputSchema: { type: "object", properties: { id: { type: "string" } } },
  },
];

server.registerTool(
  "regex_safe_tool",
  {
    description: "Sanitizes text values using a regex containing a single quote.",
    inputSchema: z.object({
      count: z.coerce.number(),
      when: z.date(),
      raw: z.any(),
    }),
    outputSchema: null,
  },
  async (s) => {
    return s.replace(/'/g, "");
  }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));
""",
        encoding="utf-8",
    )
    tools, findings = scan_mcp_tools(tmp_path)
    assert not any(f.rule_id == "MCP_DEPRECATED_SSE_TRANSPORT" for f in findings)
    by_name = {t.name: t for t in tools}
    assert "regex_safe_tool" in by_name
    assert "const_tool" in by_name
    props = by_name["regex_safe_tool"].input_schema["properties"]
    assert props["count"]["type"] == "number"
    assert props["when"]["type"] == "string"
    assert "type" not in props["raw"]
    assert any(
        f.rule_id == "MCP_UNTYPED_SCHEMA" and f.metadata.get("detail_key") == "raw"
        for f in findings
    )
    assert any(
        f.rule_id == "MCP_INVALID_OUTPUT_SCHEMA" and f.target == "regex_safe_tool" for f in findings
    )
    assert len(extract_ts_tools(ts_file.read_text(encoding="utf-8"), "server.ts")) == 2


def test_cjk_tokenization_collisions_and_skill_scanner_fixes(tmp_path: Path) -> None:
    zh_tokens = tokenize("提取发票明细和税额，不要用于合同编辑")
    assert "发票" in zh_tokens
    assert "提取" in zh_tokens
    assert "不要" not in zh_tokens

    s1 = SkillSpec(
        name="invoice-a",
        description="提取发票明细、税额和总金额信息，生成结构化账单数据。不要用于合同编辑。",
        path="a/SKILL.md",
        body="",
    )
    s2 = SkillSpec(
        name="invoice-b",
        description="提取发票明细、税额和总金额数据，输出结构化账单表格。不要用于合同编辑。",
        path="b/SKILL.md",
        body="",
    )
    cols, _ = detect_collisions([s1, s2], [])
    assert len(cols) == 1

    # Inline backtick link, URL-encoded %20 link, Chinese boundary cue, wrong-case skill.md
    d1 = tmp_path / "zh-skill"
    (d1 / "references").mkdir(parents=True)
    (d1 / "references" / "my guide.md").write_text("# Guide\n", encoding="utf-8")
    (d1 / "skill.md").write_text(
        "---\n"
        "name: zh-skill\n"
        "description: 提取发票明细、税额和总金额信息。不要用于合同编辑或音频处理。\n"
        "---\n\n"
        "示例：`[Guide](missing.md)` 不会被误报。\n"
        "查看 [文档](references/my%20guide.md)。\n",
        encoding="utf-8",
    )
    _, findings = scan_skills(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "SKILL_INVALID_FILENAME" in rule_ids
    assert "SKILL_BROKEN_LINK" not in rule_ids
    assert "SKILL_MISSING_BOUNDARIES" not in rule_ids


def test_cassette_catalog_sha_drift_and_tool_only_fn_classification(tmp_path: Path) -> None:
    skill_dir = tmp_path / "skills" / "inv"
    skill_dir.mkdir(parents=True)
    skill_md = skill_dir / "SKILL.md"
    skill_md.write_text(
        "---\nname: inv\n"
        "description: Extract structured invoice totals and tax amounts. Do not use for weather.\n"
        "---\nBody\n",
        encoding="utf-8",
    )
    suite = EvalSuite(
        name="drift-suite",
        skills_dir=str(tmp_path / "skills"),
        cases=[EvalCase(id="c1", prompt="extract invoice totals", expected_skill="inv")],
    )
    cassette = tmp_path / "c.jsonl"
    rec = evaluate_suite(
        suite,
        backend=CassetteBackend(Cassette(cassette, mode="record"), OfflineHeuristicBackend()),
    )
    assert rec.passed_cases == 1
    assert "catalog_sha" in cassette.read_text(encoding="utf-8")

    # Mutating SKILL.md description must trigger drift failure under strict mode.
    skill_md.write_text(
        "---\nname: inv\n"
        "description: Completely changed unrelated description. Do not use for invoices.\n"
        "---\nBody\n",
        encoding="utf-8",
    )
    strict = evaluate_suite(suite, backend=CassetteBackend(Cassette(cassette, mode="strict")))
    assert strict.failed_cases == 1
    assert "catalog_sha" in strict.results[0].failures[0]

    # Tool-only case missing expected tool must classify as fn, not tn.
    tool_suite = EvalSuite(
        name="tool-only",
        cases=[EvalCase(id="t1", prompt="lookup record", expected_tools=["invoice_lookup"])],
    )

    class _EmptyBackend:
        name = "empty"

        def run_case(self, case, skills, tools):
            return CaseTrace(case_id=case.id)

    rep = evaluate_suite(tool_suite, backend=_EmptyBackend())
    assert rep.results[0].trigger_classification == "fn"
    assert rep.trigger_recall == 0.0


def test_live_backend_pricing_and_reasoning_temperature(monkeypatch: pytest.MonkeyPatch) -> None:
    assert DEFAULT_ANTHROPIC_MODEL == "claude-sonnet-4-5"
    assert estimate_cost_usd("gpt-4o-mini-2024-07-18", 1_000_000, 1_000_000) == pytest.approx(0.75)
    assert estimate_cost_usd("claude-sonnet-4-5", 1000, 1000) == pytest.approx(0.018)
    assert estimate_cost_usd(
        "custom-model",
        1000,
        1000,
        input_cost_per_1m=2.0,
        output_cost_per_1m=6.0,
    ) == pytest.approx(0.008)

    captured_bodies: list[dict] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            captured_bodies.append(body)
            if self.path.endswith("/chat/completions"):
                resp = {
                    "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                    "usage": {"prompt_tokens": 1000, "completion_tokens": 500},
                }
            else:
                resp = {
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": 1000, "output_tokens": 500},
                }
            payload = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("K_OAI", "sk-test")
        monkeypatch.setenv("K_ANT", "sk-ant")
        url = f"http://127.0.0.1:{port}"
        trace_o3 = OpenAICompatibleBackend(
            model="o3-mini", base_url=url, api_key_env="K_OAI"
        ).run_case(EvalCase(id="c1", prompt="hi"), [], [])
        assert "temperature" not in captured_bodies[0]
        assert trace_o3.cost_usd > 0

        trace_gpt5 = OpenAICompatibleBackend(
            model="gpt-5-mini", base_url=url, api_key_env="K_OAI"
        ).run_case(EvalCase(id="c2", prompt="hi"), [], [])
        assert "temperature" not in captured_bodies[1]
        assert trace_gpt5.cost_usd > 0

        trace_mini = OpenAICompatibleBackend(
            model="gpt-4o-mini", base_url=url, api_key_env="K_OAI"
        ).run_case(EvalCase(id="c3", prompt="hi"), [], [])
        assert captured_bodies[2]["temperature"] == 0
        assert trace_mini.cost_usd > 0

        trace_ant = AnthropicCompatibleBackend(
            model="claude-sonnet-4-5", base_url=url, api_key_env="K_ANT"
        ).run_case(EvalCase(id="c4", prompt="hi"), [], [])
        assert trace_ant.cost_usd > 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_diff_eval_added_failures_and_zero_baseline_cost() -> None:
    base = {
        "kind": "eval",
        "summary": {"total_cost_usd": 0.0, "total_steps": 1, "total_tokens": 10},
        "cases": [{"id": "c1", "passed": True, "actual_skill": "s1", "actual_tools": []}],
    }
    cand = {
        "kind": "eval",
        "summary": {"total_cost_usd": 0.002, "total_steps": 2, "total_tokens": 20},
        "cases": [
            {"id": "c1", "passed": True, "actual_skill": "s1", "actual_tools": []},
            {"id": "c_new_fail", "passed": False, "actual_skill": None, "actual_tools": []},
        ],
    }
    diff = diff_eval_reports(base, cand, max_cost_delta_pct=20.0)
    assert diff.verdict == "REGRESSION"
    assert diff.new_failures == ["c_new_fail"]
    assert diff.deltas["added_cases"] == ["c_new_fail"]
    assert diff.deltas["cost_usd"]["delta_pct"] is None
    assert any("Cost increased from $0.000000" in r for r in diff.reasons)


def test_cli_output_mkdir_and_reporter_fixes(tmp_path: Path) -> None:
    nested = tmp_path / "deep" / "nested" / "out.json"
    html_nested = tmp_path / "html_dir" / "report.html"
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "SKILL.md").write_text(
        "---\nname: clean\ndescription: Short.\n---\nBody\n",
        encoding="utf-8",
    )
    rc = main(
        [
            "lint",
            str(clean_dir),
            "--fail-on",
            "warning",
            "--output",
            str(nested),
            "--html",
            str(html_nested),
            "--no-color",
        ]
    )
    assert rc == 1
    assert nested.is_file()
    assert html_nested.is_file()

    rep = Report(
        target="demo",
        findings=[
            Finding(
                rule_id="MCP_SHORT_DESCRIPTION",
                severity=Severity.WARNING,
                category="mcp",
                message="Contains | pipe\nand newline.",
                path="./sub/server.py",
                line=5,
                target="t1",
            )
        ],
        suppressed_count=3,
    )
    term = format_terminal(rep, color=False, fail_on="warning")
    assert "[FAIL]" in term
    assert "3 suppressed" in term
    pr = format_pr_comment(rep, fail_on="warning")
    assert "**FAIL**" in pr
    assert "Suppressed (Baseline) | 3" in pr
    assert r"\|" in pr
    assert "pipe\nand" not in pr
    html_out = format_html(rep, fail_on="warning")
    assert '<span class="status fail">FAIL</span>' in html_out
    assert "Suppressed" in html_out

    sarif = json.loads(format_sarif(rep))
    result = sarif["runs"][0]["results"][0]
    assert "primaryLocationLineHash" in result["partialFingerprints"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "sub/server.py"

    eval_rep = EvalReport(suite_name="my-suite", backend="b", suite_path="evals/my-suite.yaml")
    from mcp_skill_gate.evaluator import CaseResult

    eval_rep.results.append(
        CaseResult(
            case=EvalCase(id="c1", prompt="p"),
            trace=CaseTrace(case_id="c1"),
            passed=False,
            failures=["boom"],
        )
    )
    eval_sarif = json.loads(format_eval_sarif(eval_rep))
    assert (
        eval_sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
            "uri"
        ]
        == "evals/my-suite.yaml"
    )


def test_action_yml_has_no_expression_interpolation_in_run_blocks() -> None:
    action_data = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    for step in action_data["runs"]["steps"]:
        run_script = step.get("run", "")
        assert "${{ inputs." not in run_script
        assert "${{ github.action_path" not in run_script


def test_oss_false_positive_fixes(tmp_path: Path) -> None:
    # 1. Python low-level types.Tool referencing module-level schema dict constant
    py_file = tmp_path / "lowlevel.py"
    py_file.write_text(
        """
from typing import Any

GREET_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"name": {"type": "string"}},
    "required": ["name"],
}

def list_tools():
    return [
        types.Tool(
            name="greet",
            description="Greet the caller with a friendly message.",
            input_schema=GREET_INPUT_SCHEMA,
        )
    ]
""",
        encoding="utf-8",
    )
    py_tools, py_findings = scan_mcp_tools(py_file)
    assert len(py_tools) == 1
    assert py_tools[0].input_schema == {
        "type": "object",
        "properties": {"name": {"type": "string"}},
        "required": ["name"],
    }
    assert not any(f.rule_id == "MCP_MISSING_SCHEMA" for f in py_findings)

    # 2. TS template literal with ${CONST} interpolation and object spread { ...config, ... }
    ts_file = tmp_path / "spread_and_template.ts"
    ts_file.write_text(
        """
const REDACTED = "<redacted>";
const name = "get_env";
const config = {
  title: "Print Environment",
  description: "Returns environment variables. " + `Secrets masked as "${REDACTED}".`,
  inputSchema: { type: "object", additionalProperties: false },
};
server.registerTool(name, { ...config, annotations: { readOnlyHint: true } }, async () => ({}));
""",
        encoding="utf-8",
    )
    ts_tools, ts_findings = scan_mcp_tools(ts_file)
    assert len(ts_tools) == 1
    t = ts_tools[0]
    assert t.name == "get_env"
    assert t.title == "Print Environment"
    assert "<redacted>" in t.description
    assert t.input_schema == {"type": "object", "additionalProperties": False}
    assert t.annotations == {"readOnlyHint": True}
    assert not any(f.rule_id == "MCP_MISSING_DESCRIPTION" for f in ts_findings)
    assert not any(f.rule_id == "MCP_MISSING_SCHEMA" for f in ts_findings)
