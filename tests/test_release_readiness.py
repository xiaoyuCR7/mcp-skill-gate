"""Regression tests for v0.1.0 Day-1 release readiness fixes."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

from mcp_skill_gate.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_demo_does_not_leak_local_absolute_paths(tmp_path: Path, capsys) -> None:
    rc_txt = main(["demo", "--no-color"])
    assert rc_txt == 0
    out_txt = capsys.readouterr().out
    assert "_demo_data" not in out_txt
    assert "site-packages" not in out_txt
    assert "demo (bundled fixtures)" in out_txt

    rc_json = main(["demo", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["lint"]["target"] == "demo (bundled fixtures)"
    assert "_demo_data" not in json.dumps(payload)

    html_out = tmp_path / "demo.html"
    rc_html = main(["demo", "--html", str(html_out), "--no-color"])
    assert rc_html == 0
    html_text = html_out.read_text(encoding="utf-8")
    assert "_demo_data" not in html_text
    assert "site-packages" not in html_text


def test_cli_color_respects_term_dumb_and_no_color(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    skill_dir = tmp_path / "pdf-helper"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\nname: PDF Helper\ndescription: Helps with PDFs.\n---\nBody.\n",
        encoding="utf-8",
    )
    eval_suite = tmp_path / "eval.yaml"
    eval_suite.write_text(
        'version: "1"\nname: mini\ncases:\n  - id: c1\n    prompt: hi\n    negative: true\n',
        encoding="utf-8",
    )
    base_json = tmp_path / "base.json"
    base_json.write_text(
        json.dumps({"layer": 0, "findings": [], "summary": {"errors": 0, "warnings": 0}}),
        encoding="utf-8",
    )

    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    for env_patch in (
        {"TERM": "dumb", "NO_COLOR": ""},
        {"TERM": "xterm-256color", "NO_COLOR": "1"},
    ):
        for k, v in env_patch.items():
            if v:
                monkeypatch.setenv(k, v)
            else:
                monkeypatch.delenv(k, raising=False)
        for cmd in (
            ["lint", str(tmp_path)],
            ["rules"],
            ["demo"],
            ["eval", str(eval_suite)],
            ["diff", str(base_json), str(base_json)],
        ):
            rc = main(cmd)
            assert rc in (0, 1)
            out = capsys.readouterr().out
            assert "\033[" not in out


def test_autofix_preserves_crlf_and_is_idempotent(tmp_path: Path, capsys) -> None:
    skill_dir = tmp_path / "pdf-fix"
    skill_dir.mkdir()
    skill_file = skill_dir / "SKILL.md"
    skill_file.write_bytes(
        b"---\r\n"
        b"name: PDF Fix\r\n"
        b"description: Extract tables and text from multi-page PDF files reliably.\r\n"
        b"---\r\n\r\n"
        b"Do not use for images.\r\n"
    )
    bom_dir = tmp_path / "bom-fix"
    bom_dir.mkdir()
    bom_file = bom_dir / "SKILL.md"
    bom_file.write_bytes(
        b"\xef\xbb\xbf"
        b"---\r\n"
        b"name: BOM Fix\r\n"
        b"description: Handle UTF-8 BOM Markdown skill files cleanly on Windows.\r\n"
        b"---\r\n\r\n"
        b"Do not use for audio.\r\n"
    )
    tools_file = tmp_path / "tools.json"
    tools_file.write_bytes(
        b"{\r\n"
        b'  "tools": [\r\n'
        b"    {\r\n"
        b'      "name": "ping_tool",\r\n'
        b'      "description": "Check health status of the backend server endpoint.",\r\n'
        b'      "inputSchema": {"type": "object"},\r\n'
        b'      "outputSchema": null\r\n'
        b"    }\r\n"
        b"  ]\r\n"
        b"}\r\n"
    )

    rc1 = main(["lint", str(tmp_path), "--fix", "--no-color"])
    assert rc1 == 0
    _ = capsys.readouterr()

    sk_bytes = skill_file.read_bytes()
    bom_bytes = bom_file.read_bytes()
    js_bytes = tools_file.read_bytes()
    assert b"\r\n" in sk_bytes and b"\n" not in sk_bytes.replace(b"\r\n", b"")
    assert b"name: pdf-fix\r\n" in sk_bytes
    assert b"\r\n" in bom_bytes and b"\n" not in bom_bytes.replace(b"\r\n", b"")
    assert b"name: bom-fix\r\n" in bom_bytes
    assert b"\r\n" in js_bytes and b"\n" not in js_bytes.replace(b"\r\n", b"")
    assert b"outputSchema" not in js_bytes
    assert b'"additionalProperties": false' in js_bytes

    rc2 = main(["lint", str(tmp_path), "--fix", "--no-color"])
    assert rc2 == 0
    captured = capsys.readouterr()
    assert "No auto-fixable findings." in captured.err
    assert skill_file.read_bytes() == sk_bytes
    assert bom_file.read_bytes() == bom_bytes
    assert tools_file.read_bytes() == js_bytes


@pytest.mark.parametrize(
    "bad_response",
    [
        {"steps": 1},
        {"case_id": "c1", "called_tools": "bad"},
        {"case_id": "c1", "called_tools": None},
        {"case_id": "c1", "called_tools": [{}]},
        {"case_id": "c1", "called_tools": [{"name": "t1", "args": "bad"}]},
        {"case_id": "c1", "steps": "bad"},
        {"case_id": "c1", "cost_usd": "free"},
        {"case_id": "c1", "selected_skill": 123},
        "not-a-dict",
    ],
)
def test_eval_corrupted_cassette_response_exits_2(
    tmp_path: Path,
    bad_response,
    capsys,
) -> None:
    suite = tmp_path / "mini.yaml"
    suite.write_text(
        'version: "1"\nname: mini\ncases:\n  - id: c1\n    prompt: hello\n    negative: true\n',
        encoding="utf-8",
    )
    cas = tmp_path / "ok.cassette.jsonl"
    assert main(["eval", str(suite), "--cassette", str(cas), "--mode", "record"]) == 0
    _ = capsys.readouterr()
    entry = json.loads(cas.read_text(encoding="utf-8").strip())
    bad_cas = tmp_path / "bad.cassette.jsonl"
    bad_cas.write_text(json.dumps({**entry, "response": bad_response}) + "\n", encoding="utf-8")

    rc = main(["eval", str(suite), "--cassette", str(bad_cas), "--mode", "strict"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert "Error:" in err


@pytest.mark.parametrize(
    "payload",
    [
        {"layer": 0, "findings": None, "summary": {}},
        {"layer": 0, "findings": "bad", "summary": {}},
        {"layer": 0, "findings": [], "summary": None},
        {"layer": 0, "findings": [], "summary": {"errors": "oops"}},
        {"kind": "eval", "cases": None, "summary": {}},
        {"kind": "eval", "cases": "bad", "summary": {}},
        {"kind": "eval", "cases": [], "summary": "bad"},
        {"kind": "eval", "cases": [], "summary": {"total_steps": "oops"}},
        {
            "kind": "eval",
            "cases": [
                {"id": "c1", "passed": True, "actual_tools": [{"name": "t1", "args": "bad"}]}
            ],
            "summary": {},
        },
        {
            "kind": "eval",
            "cases": [{"id": "c1", "passed": True, "actual_tools": "bad"}],
            "summary": {},
        },
    ],
)
def test_diff_corrupted_report_structures_exit_2(
    tmp_path: Path,
    payload: dict,
    capsys,
) -> None:
    report_file = tmp_path / "bad.json"
    report_file.write_text(json.dumps(payload), encoding="utf-8")
    rc = main(["diff", str(report_file), str(report_file)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert "Error:" in err


def test_eval_circular_symlink_paths_exit_2(tmp_path: Path, capsys) -> None:
    loop = tmp_path / "loop_dir"
    try:
        os.symlink("loop_dir", loop)
    except OSError:
        pytest.skip("Symlinks are not supported in this environment.")

    for field in ("skills_dir", "tools_file"):
        suite = tmp_path / f"{field}.yaml"
        suite.write_text(
            f'version: "1"\nname: sym\n{field}: loop_dir\n'
            "cases:\n  - id: c1\n    prompt: hi\n    negative: true\n",
            encoding="utf-8",
        )
        rc = main(["eval", str(suite)])
        assert rc == 2
        err = capsys.readouterr().err
        assert "Traceback" not in err
        assert "Error:" in err


def test_skill_scanner_handles_leading_utf8_bom_and_flags_mid_text_bom(
    tmp_path: Path,
    capsys,
) -> None:
    bom_dir = tmp_path / "bom-skill"
    bom_dir.mkdir()
    (bom_dir / "SKILL.md").write_bytes(
        b"\xef\xbb\xbf---\nname: bom-skill\n"
        b"description: Skill saved with UTF-8 BOM from Windows Notepad editor.\n"
        b"---\nDo not use for audio.\n"
    )
    mid_dir = tmp_path / "mid-bom"
    mid_dir.mkdir()
    (mid_dir / "SKILL.md").write_bytes(
        b"---\nname: mid-bom\n"
        b"description: Skill with hidden mid-text BOM inside instructions body.\n"
        b"---\nDo not use for audio.\nHidden\xef\xbb\xbfmarker.\n"
    )

    rc = main(["lint", str(tmp_path), "--format", "json"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    bom_findings = [f["rule_id"] for f in data["findings"] if f["path"] == "bom-skill/SKILL.md"]
    mid_findings = [f["rule_id"] for f in data["findings"] if f["path"] == "mid-bom/SKILL.md"]
    assert bom_findings == []
    assert "SEC_HIDDEN_UNICODE" in mid_findings


def test_config_ignore_rules_and_severity_overrides_case_insensitive(
    tmp_path: Path,
    capsys,
) -> None:
    skill_dir = tmp_path / "my-skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\nname: my-skill\n"
        "description: Valid skill description with more than twenty five chars.\n"
        "---\nBody without boundary.\n",
        encoding="utf-8",
    )
    cfg = tmp_path / ".mcp-skill-gate.yaml"
    cfg.write_text("ignore_rules:\n  - skill_missing_boundaries\n", encoding="utf-8")
    rc1 = main(["lint", str(tmp_path), "--format", "json"])
    assert rc1 == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []

    cfg.write_text("severity_overrides:\n  skill_missing_boundaries: error\n", encoding="utf-8")
    rc2 = main(["lint", str(tmp_path), "--format", "json"])
    assert rc2 == 1
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "error"


def test_pyproject_sdist_include_excludes_tests() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    sdist_inc = data["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    assert "/src/mcp_skill_gate" in sdist_inc
    assert not any("tests" in entry or ".github" in entry for entry in sdist_inc)


def test_precommit_hooks_yaml_structure_includes_toml_and_yaml() -> None:
    hooks = yaml.safe_load((REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    assert isinstance(hooks, list) and len(hooks) == 1
    types_or = hooks[0]["types_or"]
    for expected in (
        "markdown",
        "python",
        "json",
        "toml",
        "yaml",
        "ts",
        "tsx",
        "javascript",
        "jsx",
    ):
        assert expected in types_or


def test_action_yml_script_security_and_behavior(tmp_path: Path) -> None:
    bash_bin = shutil.which("bash")
    if sys.platform == "win32" or bash_bin is None:
        pytest.skip("bash is required to execute action.yml composite script.")

    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    for step in action["runs"]["steps"]:
        assert "${{" not in step.get("run", "")
    run_step = next(s for s in action["runs"]["steps"] if s.get("id") == "run_gate")
    script = run_step["run"]

    dash_dir = tmp_path / "-weird"
    dash_dir.mkdir()
    (dash_dir / "tools.json").write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "get_item",
                        "description": "Fetch a single item by ID from read-only storage.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": False,
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    space_dir = tmp_path / "my app dir"
    space_dir.mkdir()
    (space_dir / "tools.json").write_text((dash_dir / "tools.json").read_text(), encoding="utf-8")

    # Provide a tiny wrapper so `mcp-skill-gate` resolves to current Python interpreter.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "mcp-skill-gate"
    shim.write_text(
        f'#!/usr/bin/env sh\nexec "{sys.executable}" -m mcp_skill_gate "$@"\n',
        encoding="utf-8",
    )
    shim.chmod(0o755)

    def _run_action(**overrides: str) -> tuple[subprocess.CompletedProcess[str], str]:
        gh_out = tmp_path / "gh_output.txt"
        gh_sum = tmp_path / "gh_summary.md"
        gh_out.write_text("", encoding="utf-8")
        gh_sum.write_text("", encoding="utf-8")
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "GITHUB_OUTPUT": str(gh_out),
            "GITHUB_STEP_SUMMARY": str(gh_sum),
            "INPUT_COMMAND": "lint",
            "INPUT_TARGET": ".",
            "INPUT_BASELINE": "",
            "INPUT_CANDIDATE": "",
            "INPUT_CASSETTE": "",
            "INPUT_MODE": "replay",
            "INPUT_FORMAT": "terminal",
            "INPUT_OUTPUT": "",
            "INPUT_FAIL_ON": "error",
            "INPUT_CATEGORY": "",
            "INPUT_MIN_SEVERITY": "",
            "INPUT_FAIL_ON_EMPTY": "false",
            "INPUT_MIN_CONFIDENCE": "",
            "INPUT_FAIL_ON_CONFIDENCE": "",
            "INPUT_MAX_CATALOG_TOKENS": "",
            "INPUT_HTML": "",
            "INPUT_MAX_COST_DELTA_PCT": "",
            "INPUT_CONFIG": "",
            "INPUT_CROSS_SERVER": "false",
            "INPUT_PROVIDER": "offline",
            "INPUT_MODEL": "",
            "INPUT_TWO_STAGE": "false",
            "INPUT_TAG": "",
            "INPUT_RUNS": "1",
            "INPUT_STEP_SUMMARY": "true",
        }
        env.update(overrides)
        proc = subprocess.run(
            [bash_bin, "-c", script],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
        )
        return proc, gh_out.read_text(encoding="utf-8")

    # Dash-prefixed target should work cleanly via `--`.
    proc_dash, _ = _run_action(INPUT_TARGET="-weird")
    assert proc_dash.returncode == 0, proc_dash.stderr

    # Space-containing target & output path should work cleanly.
    proc_sp, out_sp = _run_action(
        INPUT_TARGET="my app dir",
        INPUT_FORMAT="sarif",
        INPUT_OUTPUT="out dir/my report.sarif",
    )
    assert proc_sp.returncode == 0, proc_sp.stderr
    assert (tmp_path / "out dir" / "my report.sarif").is_file()
    assert "exit-code=0" in out_sp
    assert "out dir/my report.sarif" in out_sp

    # diff should forward fail-on=warning.
    b_rep = tmp_path / "b.json"
    c_rep = tmp_path / "c.json"
    b_rep.write_text(
        json.dumps({"layer": 0, "findings": [], "summary": {"errors": 0, "warnings": 0}}),
        encoding="utf-8",
    )
    c_rep.write_text(
        json.dumps(
            {
                "layer": 0,
                "findings": [
                    {
                        "severity": "warning",
                        "rule_id": "MCP_SHORT_DESCRIPTION",
                        "path": "a.py",
                        "target": "t1",
                        "message": "short",
                    }
                ],
                "summary": {"errors": 0, "warnings": 1},
            }
        ),
        encoding="utf-8",
    )
    proc_diff, _ = _run_action(
        INPUT_COMMAND="diff",
        INPUT_BASELINE=str(b_rep),
        INPUT_CANDIDATE=str(c_rep),
        INPUT_FAIL_ON="warning",
    )
    assert proc_diff.returncode == 1

    # diff with missing baseline/candidate exits 2 with clear error.
    proc_diff_missing, _ = _run_action(INPUT_COMMAND="diff", INPUT_BASELINE="", INPUT_CANDIDATE="")
    assert proc_diff_missing.returncode == 2
    assert "required" in proc_diff_missing.stderr

    # Newline in output input is rejected with rc=2 before writing GITHUB_OUTPUT.
    proc_nl, out_nl = _run_action(INPUT_OUTPUT="ok.json\nfake-output=pwned")
    assert proc_nl.returncode == 2
    assert "fake-output=pwned" not in out_nl

    # demo ignores output input so report-path stays empty.
    proc_demo, out_demo = _run_action(INPUT_COMMAND="demo", INPUT_OUTPUT="demo.txt")
    assert proc_demo.returncode == 0
    assert "demo.txt" not in out_demo


def test_packaging_py_typed_dynamic_version_and_readme_links() -> None:
    import re

    assert (REPO_ROOT / "src" / "mcp_skill_gate" / "py.typed").is_file()
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "version" not in pyproject["project"]
    assert "version" in pyproject["project"]["dynamic"]
    assert pyproject["tool"]["hatch"]["version"]["path"] == "src/mcp_skill_gate/_version.py"

    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    links = re.findall(r"\[[^\]]*\]\(([^)]+)\)", readme_text)
    rel = [lnk for lnk in links if not lnk.startswith(("http://", "https://", "#", "mailto:"))]
    assert rel == []


def test_action_yml_extended_inputs_and_summary_behavior(tmp_path: Path) -> None:
    bash_bin = shutil.which("bash")
    if sys.platform == "win32" or bash_bin is None:
        pytest.skip("bash is required to execute action.yml composite script.")

    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    run_step = next(s for s in action["runs"]["steps"] if s.get("id") == "run_gate")
    script = run_step["run"]

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "mcp-skill-gate"
    shim.write_text(
        f'#!/usr/bin/env sh\nexec "{sys.executable}" -m mcp_skill_gate "$@"\n',
        encoding="utf-8",
    )
    shim.chmod(0o755)

    proj = tmp_path / "proj"
    proj.mkdir()
    bad_skill = proj / "bad-skill"
    bad_skill.mkdir()
    (bad_skill / "SKILL.md").write_text(
        "---\nname: Bad Skill\ndescription: Short.\n---\nSee [missing](missing.md).\n",
        encoding="utf-8",
    )
    eval_suite = tmp_path / "suite.yaml"
    eval_suite.write_text(
        'version: "1"\nname: act-eval\ncases:\n'
        '  - id: fail-case\n    prompt: "unrelated weather question"\n'
        "    expected_skill: ghost-skill\n",
        encoding="utf-8",
    )
    b_rep = tmp_path / "b.json"
    c_rep = tmp_path / "c.json"
    b_rep.write_text(
        json.dumps({"layer": 0, "findings": [], "summary": {"errors": 0, "warnings": 0}}),
        encoding="utf-8",
    )
    c_rep.write_text(
        json.dumps(
            {
                "layer": 0,
                "findings": [
                    {
                        "severity": "error",
                        "rule_id": "SKILL_BROKEN_LINK",
                        "path": "a/SKILL.md",
                        "message": "broken",
                    }
                ],
                "summary": {"errors": 1, "warnings": 0},
            }
        ),
        encoding="utf-8",
    )

    def _run(**overrides: str) -> tuple[subprocess.CompletedProcess[str], str]:
        gh_out = tmp_path / "gh_output.txt"
        gh_sum = tmp_path / "gh_summary.md"
        gh_out.write_text("", encoding="utf-8")
        gh_sum.write_text("", encoding="utf-8")
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "GITHUB_OUTPUT": str(gh_out),
            "GITHUB_STEP_SUMMARY": str(gh_sum),
            "INPUT_COMMAND": "lint",
            "INPUT_TARGET": str(proj),
            "INPUT_BASELINE": "",
            "INPUT_CANDIDATE": "",
            "INPUT_CASSETTE": "",
            "INPUT_MODE": "replay",
            "INPUT_FORMAT": "terminal",
            "INPUT_OUTPUT": "",
            "INPUT_FAIL_ON": "error",
            "INPUT_CATEGORY": "",
            "INPUT_MIN_SEVERITY": "",
            "INPUT_FAIL_ON_EMPTY": "false",
            "INPUT_MIN_CONFIDENCE": "",
            "INPUT_FAIL_ON_CONFIDENCE": "",
            "INPUT_MAX_CATALOG_TOKENS": "",
            "INPUT_HTML": "",
            "INPUT_MARKDOWN": "",
            "INPUT_MAX_COST_DELTA_PCT": "",
            "INPUT_CONFIG": "",
            "INPUT_CROSS_SERVER": "false",
            "INPUT_PROVIDER": "offline",
            "INPUT_MODEL": "",
            "INPUT_BASE_URL": "",
            "INPUT_API_KEY_ENV": "",
            "INPUT_TIMEOUT": "",
            "INPUT_INPUT_COST_PER_1M": "",
            "INPUT_OUTPUT_COST_PER_1M": "",
            "INPUT_TWO_STAGE": "false",
            "INPUT_TAG": "",
            "INPUT_RUNS": "1",
            "INPUT_FAIL_ON_FAILURE": "true",
            "INPUT_FAIL_ON_REGRESSION": "true",
            "INPUT_STEP_SUMMARY": "true",
        }
        env.update(overrides)
        proc = subprocess.run(
            [bash_bin, "-c", script],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
        )
        return proc, gh_sum.read_text(encoding="utf-8")

    # Comma-separated category filtering works.
    proc_cat, _ = _run(INPUT_CATEGORY="skill, mcp", INPUT_FAIL_ON="none")
    assert proc_cat.returncode == 0, proc_cat.stderr
    assert "SKILL_BROKEN_LINK" in proc_cat.stdout

    # User-supplied markdown path is written and NOT deleted by EXIT trap.
    md_path = tmp_path / "out" / "summary.md"
    proc_md, sum_md = _run(INPUT_MARKDOWN=str(md_path), INPUT_FAIL_ON="none")
    assert proc_md.returncode == 0, proc_md.stderr
    assert md_path.is_file()
    assert "mcp-skill-gate Layer 0 Audit" in md_path.read_text(encoding="utf-8")
    assert "mcp-skill-gate Layer 0 Audit" in sum_md

    # JSON format with empty output writes readable Markdown summary (not raw JSON).
    proc_json, sum_json = _run(INPUT_FORMAT="json", INPUT_OUTPUT="", INPUT_FAIL_ON="none")
    assert proc_json.returncode == 0, proc_json.stderr
    assert "## mcp-skill-gate Layer 0 Audit:" in sum_json
    assert not sum_json.lstrip().startswith("{")

    # eval with empty cassette skips --mode and advisory fail-on-failure=false exits 0.
    proc_eval, _ = _run(
        INPUT_COMMAND="eval",
        INPUT_TARGET=str(eval_suite),
        INPUT_CASSETTE="",
        INPUT_MODE="strict",
        INPUT_FAIL_ON_FAILURE="false",
    )
    assert proc_eval.returncode == 0, proc_eval.stderr
    assert "--mode requires --cassette" not in proc_eval.stderr

    # diff advisory modes exit 0.
    proc_diff_adv, _ = _run(
        INPUT_COMMAND="diff",
        INPUT_BASELINE=str(b_rep),
        INPUT_CANDIDATE=str(c_rep),
        INPUT_FAIL_ON_REGRESSION="false",
    )
    assert proc_diff_adv.returncode == 0, proc_diff_adv.stderr

    proc_diff_none, _ = _run(
        INPUT_COMMAND="diff",
        INPUT_BASELINE=str(b_rep),
        INPUT_CANDIDATE=str(c_rep),
        INPUT_FAIL_ON="none",
    )
    assert proc_diff_none.returncode == 0, proc_diff_none.stderr

    # demo with html emits combined standalone HTML report.
    demo_html = tmp_path / "demo-action.html"
    proc_demo, _ = _run(INPUT_COMMAND="demo", INPUT_HTML=str(demo_html))
    assert proc_demo.returncode == 0, proc_demo.stderr
    html_text = demo_html.read_text(encoding="utf-8")
    assert "Stage 1: Layer 0 Static Audit" in html_text
    assert "Stage 2: Offline Eval Suite" in html_text
    assert "Stage 3: Regression Diff" in html_text

