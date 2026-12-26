---
name: mcp-skill-gate
description: Audit MCP Servers, client configs (.mcp.json), and SKILL.md Agent Skills using mcp-skill-gate for static lint issues, trigger collisions, security risks, context token bloat, and eval regressions. Do not use for general Python/TypeScript formatting or unrelated application unit tests.
---

# mcp-skill-gate

Use this skill whenever validating, securing, or benchmarking MCP tool definitions, `mcpServers` configs, or `SKILL.md` Agent Skills before merging changes.

## When to use

- Auditing a repository's `SKILL.md` files, Python/TypeScript/JavaScript/Go/Rust/JSON MCP tool definitions, or `.mcp.json` configs.
- Optionally introspecting a trusted local stdio or Streamable HTTP MCP server strictly in read-only mode (`--probe-stdio`, `--probe-http`, `--probe-timeout`, `--probe-header-env`), running only `initialize` and `tools/list`.
- Checking locally installed Claude Code, Codex, Cursor, VS Code, Windsurf, Gemini CLI, and GitHub Copilot skills or MCP configs (`--installed`).
- Previewing and applying safe deterministic auto-fixes (`--fix` / `--dry-run`).
- Reviewing security findings such as prompt-injection phrasing, hidden Unicode controls, credential exposure, or unpinned server commands.
- Filtering noisy heuristics with `--min-confidence` / `--fail-on-confidence`.
- Measuring always-loaded context token footprint and enforcing `--max-catalog-tokens`.
- Scaffolding (`init --eval`), recording/updating (`--mode update`), and running deterministic YAML eval suites, cassette replays, or baseline-vs-candidate regression diffs.

## Do not use for

- General application code formatting, type-checking, or business-logic unit tests unrelated to MCP or `SKILL.md`.
- Invoking unknown or mutating MCP tool calls (live probing is explicit opt-in and strictly read-only `tools/list` introspection).

## Workflow

1. **Audit the current repository (default `.`):**
   ```bash
   mcp-skill-gate lint --fail-on error --no-color
   ```
   To filter confidence tiers or enforce a context budget:
   ```bash
   mcp-skill-gate lint --min-confidence medium --fail-on-confidence medium --max-catalog-tokens 8000 --fail-on error --no-color
   ```

2. **Preview and apply safe deterministic auto-fixes:**
   ```bash
   mcp-skill-gate lint --fix --dry-run --no-color
   mcp-skill-gate lint --fix --no-color
   ```

3. **Audit locally installed skills and MCP client configs:**
   ```bash
   mcp-skill-gate lint --installed --no-color
   ```

4. **Inspect any rule ID reported by the gate:**
   ```bash
   mcp-skill-gate rules --rule <RULE_ID> --no-color
   ```
   Or list rules by category (`security`, `mcp`, `skill`, `conflict`, `budget`) or confidence (`high`, `medium`, `heuristic`):
   ```bash
   mcp-skill-gate rules --category security --no-color
   ```

5. **Check incremental adoption with baselines:**
   ```bash
   mcp-skill-gate lint . --write-baseline .mcp-skill-gate-baseline.json
   mcp-skill-gate lint . --baseline .mcp-skill-gate-baseline.json --fail-on error
   ```

6. **Scaffold, update, replay evals, and diff regressions when a suite exists:**
   ```bash
   mcp-skill-gate init --eval
   mcp-skill-gate eval skill-eval.yaml --provider openai --model gpt-4o-mini --two-stage --cassette eval.cassette.jsonl --mode update
   mcp-skill-gate eval skill-eval.yaml --cassette eval.cassette.jsonl --mode strict --fail-on-failure
   mcp-skill-gate diff baseline.json candidate.json --max-cost-delta-pct 20 --fail-on-regression
   ```

7. **Fix reported issues cleanly and re-run `mcp-skill-gate lint --fail-on warning --no-color`** until all actionable findings are resolved.
