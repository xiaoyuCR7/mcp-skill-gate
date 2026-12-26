"""Batch B tests: TS polish, lint --fix, cassette update, live retries/two-stage, eval matchers."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from mcp_skill_gate.cassette import Cassette
from mcp_skill_gate.cli import main
from mcp_skill_gate.evaluator import (
    CaseTrace,
    CassetteBackend,
    ToolCall,
    evaluate_suite,
)
from mcp_skill_gate.live_backends import LiveBackendError, OpenAICompatibleBackend
from mcp_skill_gate.mcp_scanner import scan_mcp_tools
from mcp_skill_gate.models import SkillSpec, ToolSpec
from mcp_skill_gate.reporters import (
    format_eval_html,
    format_eval_pr_comment,
    format_eval_terminal,
)
from mcp_skill_gate.spec import EvalCase, EvalSuite, SpecValidationError, load_eval_suite


def test_ts_multiline_zod_standard_schema_and_ctx_handler(tmp_path: Path) -> None:
    ts_file = tmp_path / "server.ts"
    ts_file.write_text(
        """
import { McpServer } from "@modelcontextprotocol/server";
import { toStandardJsonSchema } from "@valibot/to-json-schema";
import * as v from "valibot";
import { type } from "arktype";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

const MultiLineShape = {
  location: z
    .enum(["NYC", "LA"])
    .describe("City name"),
};

server.registerTool(
  "structured-city",
  {
    description: "Returns structured content for a chosen city.",
    inputSchema: MultiLineShape,
  },
  async ({ location }) => ({ content: [{ type: "text", text: location }] })
);

server.registerTool(
  "shout",
  {
    description: "Greet someone loudly using Valibot schema.",
    inputSchema: toStandardJsonSchema(v.object({ name: v.string(), note: v.optional(v.string()) })),
  },
  async ({ name }) => ({ content: [{ type: "text", text: name }] })
);

server.registerTool(
  "greet",
  {
    description: "Greet someone politely using ArkType schema.",
    inputSchema: type({ name: "string", "times?": "number" }),
  },
  async ({ name }) => ({ content: [{ type: "text", text: name }] })
);

server.registerTool(
  "register_user",
  {
    description: "Collect registration details through elicitation flow.",
  },
  async (ctx) => ({ content: [{ type: "text", text: String(ctx) }] })
);

server.registerTool(
  "still_missing",
  {
    description: "Takes arbitrary args object without declaring inputSchema.",
  },
  async (args) => ({ content: [{ type: "text", text: String(args) }] })
);
""",
        encoding="utf-8",
    )

    tools, findings = scan_mcp_tools(ts_file)
    by_name = {t.name: t for t in tools}

    assert by_name["structured-city"].input_schema["properties"]["location"]["type"] == "string"
    assert (
        by_name["structured-city"].input_schema["properties"]["location"]["description"]
        == "City name"
    )
    assert by_name["shout"].input_schema["required"] == ["name"]
    assert by_name["shout"].input_schema["properties"] == {
        "name": {"type": "string"},
        "note": {"type": "string"},
    }
    assert by_name["greet"].input_schema["required"] == ["name"]
    assert by_name["greet"].input_schema["properties"] == {
        "name": {"type": "string"},
        "times": {"type": "number"},
    }
    assert not any(f.rule_id == "MCP_UNTYPED_SCHEMA" for f in findings)
    assert by_name["register_user"].input_schema == {
        "type": "object",
        "properties": {},
        "required": [],
    }
    missing = {f.target for f in findings if f.rule_id == "MCP_MISSING_SCHEMA"}
    assert missing == {"still_missing"}


def test_lint_fix_and_dry_run_and_guards(tmp_path: Path, capsys) -> None:
    assert main(["lint", str(tmp_path), "--dry-run"]) == 2
    assert "--dry-run can only be used with --fix" in capsys.readouterr().err
    assert main(["lint", "--installed", "--fix"]) == 2
    assert "--fix cannot be combined with --installed" in capsys.readouterr().err

    skill_dir = tmp_path / "pdf-tools"
    skill_dir.mkdir()
    skill_file = skill_dir / "SKILL.md"
    orig_skill = (
        "---\n"
        "name: wrong-name\n"
        "description: Extract tables from PDFs cleanly. Do not use for video.\n"
        "---\n"
        "Body text stays untouched.\n"
    )
    skill_file.write_text(orig_skill, encoding="utf-8")

    manifest_file = tmp_path / "tools.json"
    manifest_file.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "ping_status",
                        "description": "Check service health and return status.",
                        "inputSchema": {"type": "object"},
                        "outputSchema": None,
                    }
                ]
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # Dry-run reports planned fixes without modifying files
    rc_dry = main(["lint", str(tmp_path), "--fix", "--dry-run", "--no-color"])
    assert rc_dry in (0, 1)
    dry_err = capsys.readouterr().err
    assert "Would fix 3 issue(s)" in dry_err
    assert skill_file.read_text(encoding="utf-8") == orig_skill
    assert json.loads(manifest_file.read_text(encoding="utf-8"))["tools"][0]["outputSchema"] is None

    # Config ignore_rules are respected by --fix
    (tmp_path / ".mcp-skill-gate.yaml").write_text(
        "ignore_rules:\n  - MCP_LOOSE_OBJECT_SCHEMA\n", encoding="utf-8"
    )
    rc_fix = main(["lint", str(tmp_path), "--fix", "--fail-on", "warning", "--no-color"])
    assert rc_fix == 0
    fix_err = capsys.readouterr().err
    assert "Fixed 2 issue(s)" in fix_err
    assert "name: pdf-tools" in skill_file.read_text(encoding="utf-8")
    assert "Body text stays untouched." in skill_file.read_text(encoding="utf-8")
    fixed_tool = json.loads(manifest_file.read_text(encoding="utf-8"))["tools"][0]
    assert "outputSchema" not in fixed_tool
    assert fixed_tool["inputSchema"] == {"type": "object"}  # ignored by config

    # Remove ignore rule and fix the remaining loose schema
    (tmp_path / ".mcp-skill-gate.yaml").unlink()
    rc_fix2 = main(["lint", str(tmp_path), "--fix", "--fail-on", "warning", "--no-color"])
    assert rc_fix2 == 0
    capsys.readouterr()
    fixed_tool2 = json.loads(manifest_file.read_text(encoding="utf-8"))["tools"][0]
    assert fixed_tool2["inputSchema"] == {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    }


def test_cassette_update_mode_dedups_and_only_reruns_drifted(tmp_path: Path) -> None:
    calls: list[str] = []

    class _CountingBackend:
        name = "counting"

        def __init__(self, version: str) -> None:
            self.version = version

        def run_case(self, case: EvalCase, skills: list[SkillSpec], tools: list[ToolSpec]):
            calls.append(case.id)
            return CaseTrace(
                case_id=case.id,
                selected_skill=case.expected_skill,
                steps=1,
                backend=self.name,
                raw_output=self.version,
            )

    cassette_path = tmp_path / "suite.jsonl"
    suite_v1 = EvalSuite(
        name="s",
        cases=[
            EvalCase(id="c1", prompt="prompt one", expected_skill="sk-a"),
            EvalCase(id="c2", prompt="prompt two", expected_skill="sk-b"),
        ],
    )
    evaluate_suite(
        suite_v1,
        backend=CassetteBackend(Cassette(cassette_path, mode="record"), _CountingBackend("v1")),
    )
    assert calls == ["c1", "c2"]
    assert len(cassette_path.read_text(encoding="utf-8").splitlines()) == 2

    # Edit only c2 and add c3; update mode must NOT re-call c1 and must dedup c2
    calls.clear()
    suite_v2 = EvalSuite(
        name="s",
        cases=[
            EvalCase(id="c1", prompt="prompt one", expected_skill="sk-a"),
            EvalCase(id="c2", prompt="prompt two EDITED", expected_skill="sk-b"),
            EvalCase(id="c3", prompt="prompt three", expected_skill="sk-c"),
        ],
    )
    evaluate_suite(
        suite_v2,
        backend=CassetteBackend(Cassette(cassette_path, mode="update"), _CountingBackend("v2")),
    )
    assert calls == ["c2", "c3"]
    lines = cassette_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3

    # Strict replay must now pass all 3 cases
    strict_rep = evaluate_suite(
        suite_v2,
        backend=CassetteBackend(Cassette(cassette_path, mode="strict"), _CountingBackend("x")),
    )
    assert strict_rep.passed_cases == 3
    assert calls == ["c2", "c3"]


def test_live_backend_sanitize_retry_local_no_key_and_two_stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_requests: list[dict] = []
    attempts = {"count": 0}

    class _TwoStageRetryHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            assert "Authorization" not in self.headers
            captured_requests.append(body)
            attempts["count"] += 1

            # Trigger one 429 retry on the first call, then return select_skill
            if attempts["count"] == 1:
                self.send_response(429)
                self.send_header("Retry-After", "0")
                self.end_headers()
                self.wfile.write(b'{"error":"rate limit"}')
                return

            has_tool_result = any(m.get("role") == "tool" for m in body.get("messages", []))
            if not has_tool_result:
                resp = {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {
                                        "id": "call_skill",
                                        "type": "function",
                                        "function": {
                                            "name": "select_skill",
                                            "arguments": json.dumps(
                                                {"skill_name": "invoice-helper"}
                                            ),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10},
                }
            else:
                resp = {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "done",
                                "tool_calls": [
                                    {
                                        "id": "call_tool",
                                        "type": "function",
                                        "function": {
                                            "name": "fetch_invoice",
                                            "arguments": json.dumps({"invoice_id": "INV-7"}),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 35, "completion_tokens": 15},
                }
            payload = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = HTTPServer(("127.0.0.1", 0), _TwoStageRetryHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.delenv("UNSET_LOCAL_KEY", raising=False)
        backend = OpenAICompatibleBackend(
            model="local-mock",
            base_url=f"http://127.0.0.1:{port}/v1",
            api_key_env="UNSET_LOCAL_KEY",
            two_stage=True,
        )
        skill = SkillSpec(
            name="invoice-helper",
            description="Handle invoice lookups.",
            path="s/SKILL.md",
            body="Always call fetch_invoice with the invoice ID.",
        )
        tool = ToolSpec(
            name="fetch_invoice",
            description="Fetch an invoice record.",
            input_schema={
                "type": "object",
                "properties": {
                    "invoice_id": {"type": "string", "pythonType": "str"},
                    "untyped_arg": {},
                },
            },
            path="srv.py",
        )
        trace = backend.run_case(EvalCase(id="c1", prompt="Get INV-7"), [skill], [tool])
    finally:
        server.shutdown()
        server.server_close()

    assert trace.selected_skill == "invoice-helper"
    assert [c.name for c in trace.called_tools] == ["fetch_invoice"]
    assert trace.input_tokens == 55
    assert trace.output_tokens == 25
    assert trace.steps == 2

    # Verify true two-stage Turn 1 exposes only select_skill
    assert [t["function"]["name"] for t in captured_requests[0]["tools"]] == ["select_skill"]

    # Verify Turn 2 received SKILL.md body, excluded select_skill, and sanitized schema
    turn2_req = captured_requests[-1]
    assert any(
        "Always call fetch_invoice" in str(m.get("content"))
        for m in turn2_req["messages"]
        if m.get("role") == "tool"
    )
    assert all(t["function"]["name"] != "select_skill" for t in turn2_req["tools"])
    sent_tool = next(t for t in turn2_req["tools"] if t["function"]["name"] == "fetch_invoice")
    sent_props = sent_tool["function"]["parameters"]["properties"]
    assert "pythonType" not in sent_props["invoice_id"]
    assert sent_props["untyped_arg"] == {"type": "string"}

    # Cloud URL with missing key still fails cleanly
    cloud = OpenAICompatibleBackend(api_key_env="UNSET_LOCAL_KEY")
    with pytest.raises(LiveBackendError, match="UNSET_LOCAL_KEY"):
        cloud.validate_config()


def test_eval_matchers_tags_runs_missing_paths_and_error_isolation(tmp_path: Path) -> None:
    # Missing explicit skills_dir / tools_file raise FileNotFoundError
    with pytest.raises(FileNotFoundError, match="skills_dir"):
        evaluate_suite(
            EvalSuite(
                name="bad-skills",
                skills_dir=str(tmp_path / "missing-skills"),
                cases=[EvalCase(id="c1", prompt="hi")],
            )
        )
    with pytest.raises(FileNotFoundError, match="tools_file"):
        evaluate_suite(
            EvalSuite(
                name="bad-tools",
                tools_file=str(tmp_path / "missing-tools.json"),
                cases=[EvalCase(id="c1", prompt="hi")],
            )
        )

    # Invalid regex matcher raises SpecValidationError
    bad_suite = tmp_path / "bad.yaml"
    bad_suite.write_text(
        """
name: bad
cases:
  - id: c1
    prompt: hi
    arg_checks:
      fn:
        code:
          regex: "[unclosed"
""",
        encoding="utf-8",
    )
    with pytest.raises(SpecValidationError, match="invalid regex"):
        load_eval_suite(bad_suite)

    # Flexible arg matchers + tags + runs=3 (pass@k vs pass^k) + per-case error isolation
    seq = {"flaky": 0}

    class _MixedBackend:
        name = "mixed"

        def run_case(self, case: EvalCase, skills: list[SkillSpec], tools: list[ToolSpec]):
            if case.id == "err-case":
                raise LiveBackendError("HTTP 500 boom")
            if case.id == "flaky":
                seq["flaky"] += 1
                inv_id = "INV-100" if seq["flaky"] == 1 else "BAD"
                return CaseTrace(
                    case_id=case.id,
                    called_tools=[
                        ToolCall(
                            name="lookup",
                            args={
                                "id": inv_id,
                                "env": "prod",
                                "note": "urgent invoice",
                                "meta": {"region": "eu-west", "tier": 2},
                                "tags": ["billing", "vip"],
                            },
                        )
                    ],
                )
            return CaseTrace(
                case_id=case.id,
                called_tools=[
                    ToolCall(
                        name="lookup",
                        args={
                            "id": "INV-42",
                            "env": "prod",
                            "note": "monthly invoice",
                            "meta": {"region": "us-east", "tier": 1},
                            "tags": ["billing"],
                        },
                    )
                ],
            )

    suite = EvalSuite(
        name="flex",
        cases=[
            EvalCase(
                id="rich",
                prompt="check",
                expected_tools=["lookup"],
                arg_checks={
                    "lookup": {
                        "id": {"regex": r"^INV-\d+$"},
                        "env": {"in": ["prod", "staging"]},
                        "note": {"contains": "invoice"},
                        "missing_field": {"exists": False},
                        "tags": {"contains": "billing"},
                        "meta": {"subset": {"region": {"regex": "^us-"}, "tier": {"eq": 1}}},
                    }
                },
                tags=["core"],
            ),
            EvalCase(
                id="flaky",
                prompt="check flaky",
                expected_tools=["lookup"],
                arg_checks={"lookup": {"id": {"regex": r"^INV-\d+$"}}},
                tags=["core"],
            ),
            EvalCase(id="err-case", prompt="boom", tags=["err"]),
        ],
    )

    rep_core = evaluate_suite(suite, backend=_MixedBackend(), tags={"core"}, runs=3)
    assert rep_core.total_cases == 2
    assert rep_core.pass_at_k == 1.0  # both passed >= 1 of 3
    assert rep_core.pass_all_k == 0.5  # only 'rich' passed 3/3
    assert rep_core.summary()["pass_at_k"] == 1.0
    assert rep_core.summary()["pass_all_k"] == 0.5
    assert "pass@k" in format_eval_terminal(rep_core, color=False)
    assert "pass@k" in format_eval_pr_comment(rep_core)
    assert "pass@3" in format_eval_html(rep_core)

    rep_all = evaluate_suite(suite, backend=_MixedBackend())
    by_id = {r.case.id: r for r in rep_all.results}
    assert by_id["rich"].passed is True
    assert by_id["err-case"].passed is False
    assert "HTTP 500 boom" in by_id["err-case"].failures[0]


def test_init_eval_creates_valid_suite(tmp_path: Path, capsys) -> None:
    out_file = tmp_path / "skill-eval.yaml"
    assert main(["init", "--eval", "--output", str(out_file)]) == 0
    assert "Created starter eval suite" in capsys.readouterr().out
    suite = load_eval_suite(out_file)
    assert len(suite.cases) == 2
    assert suite.cases[0].tags == ["smoke"]
    assert suite.cases[1].negative is True
