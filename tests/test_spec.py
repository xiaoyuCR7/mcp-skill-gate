"""Tests for the Pydantic-free YAML eval suite loader and validator."""

from __future__ import annotations

from pathlib import Path

import pytest

from skill_eval_gate.spec import SpecValidationError, load_eval_suite, parse_eval_suite


def test_parse_minimal_valid_suite() -> None:
    suite = parse_eval_suite(
        {
            "name": "smoke",
            "cases": [{"id": "c1", "prompt": "extract invoice totals"}],
        }
    )
    assert suite.name == "smoke"
    assert suite.version == "1"
    assert len(suite.cases) == 1
    assert suite.cases[0].id == "c1"
    assert suite.cases[0].negative is False
    assert suite.cases[0].expected_tools == []


def test_parse_full_case_fields() -> None:
    suite = parse_eval_suite(
        {
            "version": "1",
            "name": "full",
            "skills_dir": "./skills",
            "tools_file": "./tools.json",
            "cases": [
                {
                    "id": "c1",
                    "prompt": "lookup INV-1",
                    "expected_skill": "invoice-extractor",
                    "expected_tools": ["invoice_lookup"],
                    "forbidden_tools": ["delete_customer_records"],
                    "arg_checks": {"invoice_lookup": {"invoice_id": "INV-1"}},
                    "negative": False,
                    "max_steps": 3,
                    "max_cost_usd": 0.05,
                    "tags": ["billing"],
                }
            ],
        }
    )
    case = suite.cases[0]
    assert case.expected_skill == "invoice-extractor"
    assert case.arg_checks == {"invoice_lookup": {"invoice_id": "INV-1"}}
    assert case.max_steps == 3
    assert case.max_cost_usd == 0.05
    assert case.tags == ["billing"]
    assert suite.to_dict()["cases"][0]["id"] == "c1"


def test_rejects_non_mapping_root() -> None:
    with pytest.raises(SpecValidationError, match="mapping"):
        parse_eval_suite(["not", "a", "dict"])


def test_rejects_missing_or_empty_cases() -> None:
    with pytest.raises(SpecValidationError, match="cases"):
        parse_eval_suite({"name": "empty", "cases": []})


def test_rejects_duplicate_case_ids() -> None:
    with pytest.raises(SpecValidationError, match="Duplicate"):
        parse_eval_suite(
            {
                "cases": [
                    {"id": "dup", "prompt": "one"},
                    {"id": "dup", "prompt": "two"},
                ]
            }
        )


@pytest.mark.parametrize(
    "bad_case,match",
    [
        ("not-a-dict", "mapping"),
        ({"prompt": "hi"}, "id"),
        ({"id": "c1", "prompt": "  "}, "prompt"),
        ({"id": "c1", "prompt": "hi", "expected_skill": 123}, "expected_skill"),
        ({"id": "c1", "prompt": "hi", "expected_tools": "invoice_lookup"}, "expected_tools"),
        ({"id": "c1", "prompt": "hi", "forbidden_tools": [1]}, "forbidden_tools"),
        ({"id": "c1", "prompt": "hi", "arg_checks": ["bad"]}, "arg_checks"),
        ({"id": "c1", "prompt": "hi", "arg_checks": {"t": "bad"}}, "arg_checks"),
        ({"id": "c1", "prompt": "hi", "negative": "yes"}, "negative"),
        ({"id": "c1", "prompt": "hi", "max_steps": 0}, "max_steps"),
        ({"id": "c1", "prompt": "hi", "max_steps": True}, "max_steps"),
        ({"id": "c1", "prompt": "hi", "max_cost_usd": -1}, "max_cost_usd"),
        ({"id": "c1", "prompt": "hi", "max_cost_usd": True}, "max_cost_usd"),
    ],
)
def test_rejects_invalid_case_fields(bad_case, match: str) -> None:
    with pytest.raises(SpecValidationError, match=match):
        parse_eval_suite({"cases": [bad_case]})


def test_load_eval_suite_from_disk_and_resolve_path(tmp_path: Path) -> None:
    yaml_path = tmp_path / "skill-eval.yaml"
    yaml_path.write_text(
        "name: disk-suite\nskills_dir: ./skills\ncases:\n  - id: c1\n    prompt: hello\n",
        encoding="utf-8",
    )
    suite = load_eval_suite(yaml_path)
    assert suite.name == "disk-suite"
    assert suite.resolve_path(suite.skills_dir) == (tmp_path / "skills").resolve()


def test_load_eval_suite_missing_and_invalid_yaml(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_eval_suite(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text(":\n  - [unclosed", encoding="utf-8")
    with pytest.raises(SpecValidationError, match="Invalid YAML"):
        load_eval_suite(bad)
