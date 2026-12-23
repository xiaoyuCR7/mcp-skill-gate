# skill-eval-gate

**The lightweight zero-config static lint, trigger-conflict detector, and cross-model regression gate for MCP Servers & `SKILL.md` Agent Skills.**

One CLI to verify that your MCP tool schemas and `SKILL.md` skills are valid, don't collide during routing, and stay safe — in under 5 seconds with zero API keys.

## Why `skill-eval-gate`?

Teams maintaining [FastMCP](https://github.com/PrefectHQ/fastmcp) / MCP servers and `agentskills.io` `SKILL.md` bundles keep hitting the same engineering issues:

- Subtle description edits trigger the wrong tool or miss the right skill.
- Two skills or tools share overlapping keywords and fight for routing priority.
- Tool schemas ship with missing descriptions, untyped fields, or destructive actions lacking guardrails.
- Broken relative links and oversized `SKILL.md` files degrade context efficiency silently.

`skill-eval-gate` focuses strictly on **Layer 0 static audits, trigger-conflict analysis, and (coming in Weeks 2–4) deterministic replay & cross-model regression gating** — without pulling in heavy evaluation platforms.

## Quickstart

```bash
# Run the built-in 5-second zero-API-key demo
uvx skill-eval-gate demo

# Audit any directory containing SKILL.md files and MCP tool schemas
skill-eval-gate lint ./examples/demo_skills

# Emit JSON, SARIF (GitHub Code Scanning), JUnit XML, or single-file HTML
skill-eval-gate lint ./examples/demo_skills --json
skill-eval-gate lint ./examples/demo_skills --sarif --output results.sarif
skill-eval-gate lint ./examples/demo_skills --html report.html
```

To run from a local checkout:

```bash
pip install -e ".[dev]"
skill-eval-gate demo
pytest -q
```

## What Layer 0 Checks (Week 1 Prototype)

| Scanner | Checks |
| --- | --- |
| **`skill_scanner`** | YAML frontmatter presence & validity, missing/empty `name` or `description`, identifier style, oversized `SKILL.md` warnings, broken relative links, vague descriptions, missing usage/boundary rules, duplicate skill names, non-UTF-8 encoding errors |
| **`mcp_scanner`** | Static inspection of MCP JSON definitions (`tools.json` / `inputSchema`) and Python `@mcp.tool` / `@server.tool` decorators via AST: missing/short descriptions, missing or untyped schemas, loose object schemas, risky destructive tools without guardrail hints, duplicate tool names, naming conventions |
| **`conflict`** | Pairwise Jaccard and TF-IDF cosine token overlap across `skill <-> skill`, `tool <-> tool`, and `skill <-> tool` to catch ambiguous routing collisions early |
| **`reporters`** | Clean ANSI terminal summary, deterministic JSON, SARIF 2.1.0, JUnit XML, and zero-dependency single-file HTML with inline SVG metrics |

## Exit Codes

- `0` — Audit passed the configured `--fail-on` threshold (`error` by default).
- `1` — One or more findings met or exceeded `--fail-on` (`error` or `warning`).
- `2` — Invalid CLI usage or target path not found.

## Roadmap

- **Week 1 (Current):** Project skeleton, `SKILL.md` & MCP Layer 0 static scanners, Jaccard/TF-IDF conflict detector, zero-key 5-second demo, JSON/SARIF/JUnit/HTML reporters, pytest suite, and GitHub Actions CI.
- **Week 2:** Declarative YAML eval cases, live MCP `stdio` / Streamable HTTP discovery, and SHA-256 sorted-key JSONL cassette replay (zero token cost CI).
- **Week 3:** `diff` regression gate comparing baseline vs. candidate runs, trigger confusion matrices (Precision/Recall/F1), LCS trajectory stability, and GitHub PR comment Markdown templates.
- **Week 4:** Reusable Composite GitHub Action, cross-model drift benchmark report across popular open-source MCP servers and skills, and public release prep.

## Author

**Evan A. Xiong** ([@xiaoyuCR7](https://github.com/xiaoyuCR7))

## License

MIT License — see [LICENSE](LICENSE).
