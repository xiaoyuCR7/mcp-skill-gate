"""Defensive stability, chaos edge-case, and `init` CLI tests."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from mcp_skill_gate.cassette import Cassette, CassetteError, CassetteMissingError
from mcp_skill_gate.cli import main
from mcp_skill_gate.config import ConfigError, load_baseline, load_config
from mcp_skill_gate.diff import diff_report_files
from mcp_skill_gate.runner import run_layer0_audit
from mcp_skill_gate.spec import SpecValidationError, load_eval_suite


def test_non_utf8_and_binary_and_large_files_handled_gracefully(tmp_path: Path) -> None:
    bad_skill = tmp_path / "bad-skill"
    bad_skill.mkdir()
    (bad_skill / "SKILL.md").write_bytes(b"\xff\xfe\x00\x80invalid")

    bad_py = tmp_path / "bad_server.py"
    bad_py.write_bytes(b"\xff\xfe invalid python")

    bad_ts = tmp_path / "bad_server.ts"
    bad_ts.write_bytes(b"\xff\xfe invalid ts")

    bad_json = tmp_path / "tools.json"
    bad_json.write_bytes(b"\xff\xfe invalid json")

    binary_py = tmp_path / "binary_blob.py"
    binary_py.write_bytes(b"def foo(): pass\x00\x00\x00binary")

    large_ts = tmp_path / "generated.ts"
    large_ts.write_text("//" + ("x" * (2 * 1024 * 1024 + 64)), encoding="utf-8")

    report = run_layer0_audit(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}
    assert "MCP_ENCODING" in rule_ids
    # Binary SKILL.md is skipped safely without crashing.
    assert report.duration_ms >= 0


def test_crlf_frontmatter_and_circular_symlink_safe(tmp_path: Path) -> None:
    skill_dir = tmp_path / "crlf-skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_bytes(
        b"---\r\n"
        b"name: crlf-skill\r\n"
        b"description: Handles Windows CRLF line endings cleanly. Do not use for other tasks.\r\n"
        b"---\r\n"
        b"\r\n"
        b"# CRLF Skill\r\n"
    )
    loop_link = tmp_path / "loop"
    try:
        os.symlink(tmp_path, loop_link)
    except OSError:
        pytest.skip("Symlinks unavailable in this environment.")

    report = run_layer0_audit(tmp_path)
    assert len(report.skills) == 1
    assert report.skills[0].name == "crlf-skill"
    assert report.summary()["errors"] == 0


def test_corrupted_config_and_baseline_return_clean_cli_exit_2(tmp_path: Path, capsys) -> None:
    bad_cfg = tmp_path / ".mcp-skill-gate.yaml"
    bad_cfg.write_text("ignore_rules: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad_cfg)

    bad_bl = tmp_path / "baseline.json"
    bad_bl.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_baseline(bad_bl)

    rc = main(["lint", str(tmp_path), "--config", str(bad_cfg)])
    assert rc == 2
    assert "Error:" in capsys.readouterr().err

    rc2 = main(["lint", str(tmp_path), "--baseline", str(tmp_path / "missing.json")])
    assert rc2 == 2
    assert "Error:" in capsys.readouterr().err


def test_eval_replay_diff_edge_cases(tmp_path: Path, capsys) -> None:
    empty_suite = tmp_path / "empty.yaml"
    empty_suite.write_text("name: empty\ncases: []\n", encoding="utf-8")
    with pytest.raises(SpecValidationError):
        load_eval_suite(empty_suite)

    dup_suite = tmp_path / "dup.yaml"
    dup_suite.write_text(
        "name: dup\ncases:\n"
        "  - id: same\n    prompt: hello\n"
        "  - id: same\n    prompt: world\n",
        encoding="utf-8",
    )
    with pytest.raises(SpecValidationError, match="Duplicate"):
        load_eval_suite(dup_suite)

    bad_cassette = tmp_path / "bad.jsonl"
    bad_cassette.write_text("{corrupted json line\n", encoding="utf-8")
    with pytest.raises(CassetteError, match="line 1"):
        Cassette(bad_cassette, mode="strict")

    missing_cassette = tmp_path / "empty.jsonl"
    c = Cassette(missing_cassette, mode="strict")
    with pytest.raises(CassetteMissingError):
        c.lookup("case-1", {"prompt": "hi"})

    bad_report = tmp_path / "array.json"
    bad_report.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        diff_report_files(bad_report, bad_report)

    rc = main(["diff", str(tmp_path / "nope.json"), str(bad_report)])
    assert rc == 2
    assert "Error:" in capsys.readouterr().err


def test_deterministic_ordering(tmp_path: Path) -> None:
    for idx in ("c", "a", "b"):
        d = tmp_path / f"skill-{idx}"
        d.mkdir()
        (d / "SKILL.md").write_text(
            f"---\nname: skill-{idx}\ndescription: Test skill {idx}.\n---\n",
            encoding="utf-8",
        )
    r1 = run_layer0_audit(tmp_path)
    r2 = run_layer0_audit(tmp_path)
    assert [s.path for s in r1.skills] == [s.path for s in r2.skills]
    assert [(f.path, f.rule_id, f.target) for f in r1.findings] == [
        (f.path, f.rule_id, f.target) for f in r2.findings
    ]


def test_init_command_scaffolds_and_refuses_overwrite(tmp_path: Path, capsys) -> None:
    cfg_path = tmp_path / ".mcp-skill-gate.yaml"
    assert main(["init", "--output", str(cfg_path)]) == 0
    assert cfg_path.is_file()
    loaded = load_config(cfg_path)
    assert loaded.cross_server_collisions is False

    # Refuse overwrite without --force
    assert main(["init", "--output", str(cfg_path)]) == 2
    assert "already exists" in capsys.readouterr().err

    # Allow overwrite with --force
    assert main(["init", "--output", str(cfg_path), "--force"]) == 0
