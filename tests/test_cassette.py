"""Tests for append-only JSONL cassette recording, replay, and drift detection."""

from __future__ import annotations

from pathlib import Path

import pytest

from skill_eval_gate.cassette import (
    Cassette,
    CassetteError,
    CassetteMismatchError,
    CassetteMissingError,
    canonical_json,
    diff_mappings,
    fingerprint_request,
)


def test_canonical_json_and_fingerprint_are_key_order_invariant() -> None:
    a = {"b": 1, "a": {"y": 2, "x": 3}}
    b = {"a": {"x": 3, "y": 2}, "b": 1}
    assert canonical_json(a) == canonical_json(b)
    assert fingerprint_request(a) == fingerprint_request(b)


def test_diff_mappings_reports_nested_changes() -> None:
    diffs = diff_mappings(
        {"prompt": "old", "args": {"id": "1", "dry_run": True}},
        {"prompt": "new", "args": {"id": "1", "extra": 9}},
    )
    assert any("prompt" in d and "'old'" in d and "'new'" in d for d in diffs)
    assert any("args.dry_run" in d and "missing" in d for d in diffs)
    assert any("args.extra" in d and "unexpected" in d for d in diffs)


def test_record_and_strict_replay_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "run.jsonl"
    rec = Cassette(path, mode="record")
    req = {"case_id": "c1", "prompt": "extract invoice", "backend": "offline-heuristic"}
    resp = {"case_id": "c1", "selected_skill": "invoice-extractor", "called_tools": []}
    rec.record("c1", req, resp, meta={"note": "v1"})

    player = Cassette(path, mode="strict")
    entry = player.lookup("c1", req)
    assert entry is not None
    assert entry.response == resp
    assert len(player.entries) == 1


def test_strict_mode_raises_on_missing_entry(tmp_path: Path) -> None:
    path = tmp_path / "empty.jsonl"
    player = Cassette(path, mode="strict")
    with pytest.raises(CassetteMissingError, match="c-missing"):
        player.lookup("c-missing", {"case_id": "c-missing", "prompt": "hi"})


def test_replay_mode_returns_none_on_missing_entry(tmp_path: Path) -> None:
    path = tmp_path / "empty.jsonl"
    player = Cassette(path, mode="replay")
    assert player.lookup("c-missing", {"case_id": "c-missing", "prompt": "hi"}) is None


def test_replay_and_strict_raise_with_drift_details_on_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "drift.jsonl"
    rec = Cassette(path, mode="record")
    rec.record("c1", {"prompt": "original prompt", "tool": "a"}, {"case_id": "c1"})

    for mode in ("replay", "strict"):
        player = Cassette(path, mode=mode)  # type: ignore[arg-type]
        with pytest.raises(CassetteMismatchError, match="prompt"):
            player.lookup("c1", {"prompt": "edited prompt", "tool": "a"})


def test_malformed_jsonl_and_invalid_mode(tmp_path: Path) -> None:
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not-json\n", encoding="utf-8")
    with pytest.raises(CassetteError, match="Malformed JSON"):
        Cassette(bad, mode="replay")
    with pytest.raises(ValueError, match="Unsupported cassette mode"):
        Cassette(tmp_path / "x.jsonl", mode="bogus")  # type: ignore[arg-type]
