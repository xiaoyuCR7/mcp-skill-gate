# What mcp-skill-gate checks (detailed)

This page holds the parser- and scanner-level details. For the per-rule reference (severity, confidence, fix), see [RULES.md](RULES.md) or run `mcp-skill-gate rules`. For eval suites, flexible `arg_checks` matchers, cassette modes, and `pass@k`, see [EVAL.md](EVAL.md).

## Coverage by area

- **Security (`SEC_*`, `MCP_CONFIG_HARDCODED_SECRET`, `MCP_CONFIG_UNPINNED_NPX`)**: Trojan-Source bidi/zero-width/tag Unicode smuggling, `<IMPORTANT>`/`<SYSTEM>` tool poisoning, English/Chinese prompt override and stealth secrecy directives, cross-tool shadowing, credential exfiltration lures (`~/.ssh`, `~/.aws/credentials`, `.env` + network/encoding actions, including inline backticks and fenced bash blocks), `curl | sh` remote pipes, overly broad `allowed-tools` (`*`, `Bash(*)`), plaintext secrets in client configs, and unpinned `npx`/`uvx` commands.
- **MCP (`2026-07-28`)**: validates `title`, `outputSchema` (non-null object), `x-mcp-header`, `annotations` conflicts (`readOnlyHint` vs `destructiveHint`, including Python `ToolAnnotations(...)` calls and dicts), low-level `types.Tool(...)` calls, `mcp.add_tool(fn)`, `Annotated`/`Field` descriptions, module-level string constants, TS/JS Zod (`.describe()`, multiline), Standard Schema builders (`Valibot`, `ArkType`, `TypeBox`), `fromJsonSchema`/`jsonSchema2020`/`toStandardJsonSchema`, zero-argument and context-only handlers, deprecated `HTTP+SSE` transport usage, `mcpServers` / VS Code `servers` / Claude `~/.claude.json` `projects.*.mcpServers` / Codex `config.toml` configs (with JSONC comment/trailing-comma support), and `server.json` Registry manifests.
- **Agent Skills (`SKILL.md` / `agentskills.io`)**: validates `SKILL.md` filename casing (`SKILL_INVALID_FILENAME`), `name` (`<= 64` chars, matches resolved parent directory), `description` (`<= 1024` chars), `compatibility` (`<= 500` chars), `metadata` mappings, boolean extended fields (`disable-model-invocation`, `user-invocable`), English and Chinese boundary cues, URL-decoded relative links, and skips inline code spans and placeholder links such as `[Title](URL)`.
- **Safe Auto-Fix (`lint --fix` / `--dry-run`)**: deterministically normalizes `SKILL.md` `name` to match a valid parent directory, deletes JSON `outputSchema: null`, and tightens exact empty `{"type": "object"}` schemas (skipping JSONC files and honoring config/baseline ignores).
- **Context Budget (`MCP_BLOATED_TOOL_SCHEMA`, `MCP_SERVER_TOKEN_BLOAT`)**: estimates ASCII + CJK catalog tokens, flags bloated individual tool schemas (`> 800` tokens) and server scopes (`> 8,000` tokens), and enforces `--max-catalog-tokens` / `max_catalog_tokens` as an `ERROR`.
- **Directory Hygiene**: skips `tests/`, `test/`, `__tests__/`, `snapshots/`, and `__snapshots__/` fixtures relative to scan root, enforces cycle-safe symlink handling (`followlinks=False` for repo scans, realpath dedup for `--installed`), caps scanned files at 2 MiB, and preserves dot-prefixed skill paths such as `.claude/skills/`, `.agents/skills/`, `.github/skills/`, `.gemini/skills/`, and `.cursor/skills/`.

## Architecture

```text
                ┌──────────────────────────┐
  SKILL.md ───► │  Layer 0: Static Audit   │ ──► findings, security, collisions,
  MCP tools ──► │  (lint, security, budget │     token footprint, SARIF / HTML
  .mcp.json ──► │   & conflict.py)         │
                └──────────────────────────┘
                             │
                             ▼
                ┌──────────────────────────┐
  skill-eval    │  Layer 1: Eval & Replay  │ ──► precision/recall/F1, tool accuracy,
  .yaml     ──► │  (spec + cassette +      │     arg checks, budgets (JSON/JUnit)
                │   evaluator.py)          │
                └──────────────────────────┘
                             │
                  baseline.json vs candidate.json
                             ▼
                ┌──────────────────────────┐
                │  Regression Diff Gate    │ ──► PASS / REGRESSION + PR Comment
                │  (diff.py)               │     exit 1 on failure or cost spike
                └──────────────────────────┘
```
