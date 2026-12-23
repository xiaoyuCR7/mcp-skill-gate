---
name: mcp-skill-gate
description: Audit MCP Servers, client configs (.mcp.json), and SKILL.md Agent Skills using mcp-skill-gate for static lint issues, trigger collisions, security risks, context token bloat, and eval regressions. Do not use for general Python/TypeScript formatting or unrelated application unit tests.
---

# mcp-skill-gate

Use this skill whenever validating, securing, or benchmarking MCP tool definitions, `mcpServers` configs, or `SKILL.md` Agent Skills before merging changes.

## When to use

- Auditing a repository's `SKILL.md` files, Python/TypeScript/JSON MCP tool definitions, or `.mcp.json` configs.
- Checking locally installed Claude Code, Codex, and Cursor skills or MCP configs (`--installed`).
- Reviewing security findings such as prompt-injection phrasing, hidden Unicode controls, credential exposure, or unpinned server commands.
- Measuring always-loaded context token footprint and enforcing `--max-catalog-tokens`.
- Running deterministic YAML eval suites, cassette replays, or baseline-vs-candidate regression diffs.

## Do not use for

- General application code formatting, type-checking, or business-logic unit tests unrelated to MCP or `SKILL.md`.
- Executing untrusted MCP servers directly (this tool runs static analysis and offline replay only).

## Workflow

1. **Audit the current repository (default `.`):**
   ```bash
   mcp-skill-gate lint --fail-on error --no-color
   ```
   To enforce a context budget:
   ```bash
   mcp-skill-gate lint --max-catalog-tokens 8000 --fail-on error --no-color
   ```

2. **Audit locally installed skills and MCP client configs:**
   ```bash
   mcp-skill-gate lint --installed --no-color
   ```

3. **Inspect any rule ID reported by the gate:**
   ```bash
   mcp-skill-gate rules --rule <RULE_ID> --no-color
   ```
   Or list rules by category (`security`, `mcp`, `skill`, `conflict`, `budget`):
   ```bash
   mcp-skill-gate rules --category security --no-color
   ```

4. **Check incremental adoption with baselines:**
   ```bash
   mcp-skill-gate lint . --write-baseline .mcp-skill-gate-baseline.json
   mcp-skill-gate lint . --baseline .mcp-skill-gate-baseline.json --fail-on error
   ```

5. **Run eval replay and regression diff when a suite exists:**
   ```bash
   mcp-skill-gate eval skill-eval.yaml --cassette eval.cassette.jsonl --mode strict --fail-on-failure
   mcp-skill-gate diff baseline.json candidate.json --max-cost-delta-pct 20 --fail-on-regression
   ```

6. **Fix reported issues cleanly and re-run `mcp-skill-gate lint --fail-on warning --no-color`** until all actionable findings are resolved.
