"""Tests for zero-dependency TypeScript/JavaScript MCP tool extraction."""

from __future__ import annotations

from pathlib import Path

from mcp_skill_gate.mcp_scanner import scan_mcp_tools
from mcp_skill_gate.runner import run_layer0_audit
from mcp_skill_gate.ts_mcp_scanner import extract_ts_tools


def test_extract_register_tool_inline_and_zod() -> None:
    src = """
    import { McpServer } from "@modelcontextprotocol/server";
    import { z } from "zod";

    // server.registerTool("commented_out", { description: "Should not match" }, () => {});
    server.registerTool(
      "get_weather",
      {
        title: "Get Weather",
        description: "Fetch current weather " + "for a requested city.",
        inputSchema: z.object({
          city: z.string().describe("City name"),
          units: z.enum(["c", "f"]).optional(),
        }),
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
        },
      },
      async ({ city }) => ({ content: [{ type: "text", text: city }] })
    );
    """
    tools = extract_ts_tools(src, "src/server.ts")
    assert len(tools) == 1
    t = tools[0]
    assert t.name == "get_weather"
    assert t.title == "Get Weather"
    assert t.description == "Fetch current weather for a requested city."
    assert t.source == "typescript"
    assert t.annotations == {"readOnlyHint": True, "destructiveHint": False}
    assert t.input_schema is not None
    assert t.input_schema["required"] == ["city"]
    assert t.input_schema["properties"]["city"]["type"] == "string"
    assert t.input_schema["properties"]["units"]["type"] == "string"


def test_extract_register_tool_local_consts() -> None:
    src = """
    const ToolSchema = z.object({
      message: z.string(),
      count: z.number().default(1),
    });
    const name = "echo_message";
    const config = {
      title: "Echo Message",
      description: "Echoes back the provided message string.",
      inputSchema: ToolSchema,
      annotations: { readOnlyHint: true, destructiveHint: false },
    };
    server.registerTool(name, config, async () => ({ content: [] }));
    """
    tools = extract_ts_tools(src, "tools/echo.ts")
    assert len(tools) == 1
    t = tools[0]
    assert t.name == "echo_message"
    assert t.title == "Echo Message"
    assert t.input_schema is not None
    assert t.input_schema["required"] == ["message"]
    assert t.input_schema["properties"]["count"]["type"] == "number"


def test_extract_server_tool_overload_and_list_tools_handler() -> None:
    src = """
    mcpServer.tool(
      "search_docs",
      "Search internal engineering documentation by keyword.",
      { query: z.string(), limit: z.number().optional() },
      { readOnlyHint: true },
      async () => ({ content: [] })
    );

    server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: [
        {
          name: "delete_record",
          description: "Permanently deletes a database record.",
          inputSchema: {
            type: "object",
            properties: { id: { type: "string" } },
          },
          annotations: { destructiveHint: true },
        },
      ],
    }));

    // Must not match unrelated receiver
    console.tool("ignored_tool", "Should not be parsed", () => {});
    """
    tools = extract_ts_tools(src, "src/index.ts")
    names = [t.name for t in tools]
    assert names == ["search_docs", "delete_record"]
    assert tools[0].input_schema is not None
    assert tools[0].input_schema["required"] == ["query"]
    assert tools[1].annotations == {"destructiveHint": True}


def test_ts_scanner_skips_ignored_dirs_and_generated_files(tmp_path: Path) -> None:
    sample_tool = (
        'server.registerTool("real_tool", '
        '{ description: "Real tool with sufficient description.", '
        "inputSchema: z.object({ q: z.string() }) }, async () => ({}));"
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "server.ts").write_text(sample_tool, encoding="utf-8")

    for skip_dir in ("node_modules", "dist", "build", ".next", "coverage", "__tests__"):
        d = tmp_path / skip_dir
        d.mkdir()
        (d / "fake.ts").write_text(sample_tool, encoding="utf-8")

    (tmp_path / "src" / "types.d.ts").write_text(sample_tool, encoding="utf-8")
    (tmp_path / "src" / "bundle.min.js").write_text(sample_tool, encoding="utf-8")
    (tmp_path / "src" / "server.test.ts").write_text(sample_tool, encoding="utf-8")

    tools, findings = scan_mcp_tools(tmp_path)
    assert len(tools) == 1
    assert tools[0].path == "src/server.ts"
    assert not any(f.rule_id == "MCP_DUPLICATE_TOOL_NAME" for f in findings)


def test_ts_scanner_flags_deprecated_sse_and_package_scoping(tmp_path: Path) -> None:
    for pkg in ("pkg-a", "pkg-b"):
        d = tmp_path / pkg
        d.mkdir()
        (d / "package.json").write_text('{"name": "' + pkg + '"}', encoding="utf-8")
        (d / "server.ts").write_text(
            'import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";\n'
            'server.registerTool("ping", {\n'
            '  description: "Checks server liveness and returns pong.",\n'
            "  inputSchema: z.object({}),\n"
            "}, async () => ({}));\n",
            encoding="utf-8",
        )

    report = run_layer0_audit(tmp_path)
    assert len(report.tools) == 2
    assert not any(f.rule_id == "MCP_DUPLICATE_TOOL_NAME" for f in report.findings)
    assert sum(1 for f in report.findings if f.rule_id == "MCP_DEPRECATED_SSE_TRANSPORT") == 2

    cross = run_layer0_audit(tmp_path, cross_server_collisions=True)
    assert any(f.rule_id == "MCP_DUPLICATE_TOOL_NAME" for f in cross.findings)
