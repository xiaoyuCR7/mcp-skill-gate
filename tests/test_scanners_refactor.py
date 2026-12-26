"""Tests for modular scanners/ and reporters/ packages and shared C-family lexing."""

from __future__ import annotations

from pathlib import Path

import pytest

import mcp_skill_gate.mcp_scanner as mcp_facade
import mcp_skill_gate.reporters as reporters_pkg
import mcp_skill_gate.ts_mcp_scanner as ts_facade
from mcp_skill_gate.models import Finding, Severity, ToolSpec
from mcp_skill_gate.scanners import (
    DEFAULT_MCP_SCANNER_REGISTRY,
    ScannerRegistry,
    ScanResult,
    get_default_mcp_scanners,
)
from mcp_skill_gate.scanners.c_syntax import (
    LexMode,
    find_matching,
    mask_c_comments,
    split_top_level,
)


class _DummyScanner:
    name = "dummy"

    def __init__(self, tool: ToolSpec, finding: Finding | None = None) -> None:
        self._tool = tool
        self._finding = finding

    def scan(self, target: Path, *, ignore_paths: list[str] | None = None) -> ScanResult:
        findings = [self._finding] if self._finding else []
        return ScanResult(tools=[self._tool], findings=findings, configs_scanned=1)


def test_scanner_registry_deterministic_order_and_duplicate_guard(tmp_path: Path) -> None:
    tool_a = ToolSpec(name="alpha", description="First tool desc.", input_schema={}, path="a.x")
    tool_b = ToolSpec(name="beta", description="Second tool desc.", input_schema={}, path="b.x")
    reg = ScannerRegistry([_DummyScanner(tool_a)])
    with pytest.raises(ValueError, match="already registered"):
        reg.register(_DummyScanner(tool_b))

    class _SecondScanner(_DummyScanner):
        name = "second"

    reg.register(_SecondScanner(tool_b))
    assert [s.name for s in reg.list_scanners()] == ["dummy", "second"]
    res = reg.scan_all(tmp_path)
    assert [t.name for t in res.tools] == ["alpha", "beta"]
    assert res.configs_scanned == 2

    default_names = [s.name for s in get_default_mcp_scanners()]
    assert "json-config" in default_names
    assert "python" in default_names
    assert "typescript" in default_names
    assert "toml-config" in default_names
    assert DEFAULT_MCP_SCANNER_REGISTRY.list_scanners() == get_default_mcp_scanners()


def test_facades_and_reporters_package_exports() -> None:
    for attr in (
        "scan_mcp_tools",
        "scan_mcp_tools_with_stats",
        "audit_toml_mcp_config",
        "audit_single_tool",
        "audit_tool_catalog",
    ):
        assert callable(getattr(mcp_facade, attr))
    for attr in ("extract_ts_tools", "scan_ts_js_mcp_files", "iter_ts_js_files"):
        assert callable(getattr(ts_facade, attr))
    for attr in (
        "format_terminal",
        "format_json",
        "format_sarif",
        "format_html",
        "format_junit",
        "format_pr_comment",
        "format_eval_terminal",
        "format_eval_json",
        "format_eval_sarif",
        "format_eval_html",
        "format_eval_junit",
        "format_eval_pr_comment",
        "format_diff_terminal",
        "format_diff_json",
        "format_diff_sarif",
        "format_diff_html",
        "format_diff_junit",
        "format_diff_pr_comment",
        "format_demo_html",
    ):
        assert callable(getattr(reporters_pkg, attr))


def test_c_syntax_ts_jsx_and_regex_literals() -> None:
    src = 'const x = <div>{"a"}</div>;\nconst y = s.replace(/\'/g, ""); // comment\n'
    masked = mask_c_comments(src, mode=LexMode.TS)
    assert "comment" not in masked
    assert "<div>" in masked and "</div>" in masked
    assert masked.count("\n") == src.count("\n")


def test_c_syntax_go_raw_backtick_strings_with_backslashes() -> None:
    src = 's := `{"a": "b\\"} // not a comment`\n// real comment\ncall(`x, y`, "a, b", (1, 2))\n'
    masked = mask_c_comments(src, mode=LexMode.GO)
    assert "not a comment" in masked
    assert "real comment" not in masked
    assert masked.count("\n") == src.count("\n")

    call_line = src.splitlines()[2]
    open_idx = call_line.index("(")
    close_idx = find_matching(call_line, open_idx, "(", ")", mode=LexMode.GO)
    assert close_idx == len(call_line) - 1
    args = split_top_level(call_line[open_idx + 1 : close_idx], mode=LexMode.GO)
    assert args == ["`x, y`", '"a, b"', "(1, 2)"]


def test_c_syntax_rust_lifetimes_raw_strings_and_nested_comments() -> None:
    src = (
        "impl<'a> Foo<'a> {\n"
        "    /* outer /* nested // still comment */ still outer */\n"
        "    fn bar(&'static self) -> &'a str { r#\"a /* not */ ) {\"# }\n"
        "    // line comment\n"
        "    let c = '\\n';\n"
        '    let b = br#"hello, world"#;\n'
        "}\n"
    )
    masked = mask_c_comments(src, mode=LexMode.RUST)
    assert "nested" not in masked
    assert "still outer" not in masked
    assert "line comment" not in masked
    assert "not */" in masked
    assert "hello, world" in masked
    assert masked.count("\n") == src.count("\n")

    open_idx = masked.index("{")
    close_idx = find_matching(masked, open_idx, "{", "}", mode=LexMode.RUST)
    assert close_idx == masked.rindex("}")


def test_dummy_scanner_handles_severity_and_line() -> None:
    f = Finding(
        rule_id="MCP_EMPTY_NAME",
        severity=Severity.ERROR,
        category="mcp",
        message="empty",
        path="x.go",
    )
    t = ToolSpec(name="", description="", input_schema=None, path="x.go")
    res = ScannerRegistry([_DummyScanner(t, f)]).scan_all(Path("."))
    assert len(res.findings) == 1
    assert res.findings[0].severity == Severity.ERROR
