# What mcp-skill-gate checks (detailed)

This page holds the parser- and scanner-level details. For the per-rule reference (severity, confidence, fix), see [RULES.md](RULES.md) or run `mcp-skill-gate rules`. For eval suites, flexible `arg_checks` matchers, cassette modes, and `pass@k`, see [EVAL.md](EVAL.md).

## Coverage by area

- **Security (`SEC_*`, `MCP_CONFIG_HARDCODED_SECRET`, `MCP_CONFIG_UNPINNED_NPX`)**: Trojan-Source bidi/zero-width/tag Unicode smuggling, `<IMPORTANT>`/`<SYSTEM>` tool poisoning (ignoring bare inline-code references like `` `<IMPORTANT>` ``), English/Chinese prompt override and stealth secrecy directives, cross-tool shadowing, credential exfiltration lures (`~/.ssh`, `$HOME/.ssh`, `${HOME}/.ssh`, `~/.aws/credentials`, `.env` + English/Chinese network/encoding actions, including inline backticks, fenced bash blocks, tool titles, and symmetric CJK defensive exclusions), `curl | sh` / `bash <(curl ...)` / `sudo` / `env` / line-continued remote pipes, overly broad `allowed-tools` (`*`, `Bash(*)`, `Bash(*:*)`, `Bash(**)`, `Shell(*)`, `Shell(*:*)`, `Shell(**)`, whitespace-normalized), plaintext secrets in client configs, and unpinned `npx`/`uvx` commands.
- **MCP (`2026-07-28`)**: validates `title`, `outputSchema` (non-null object), `x-mcp-header`, `annotations` conflicts (`readOnlyHint` + `destructiveHint` and misleading `readOnlyHint: true` on mutating/destructive names or descriptions, including Python snake_case `ToolAnnotations(...)`, module-level constants, and dicts), mild-named destructive tools via description cues, low-level `types.Tool(...)` calls, `mcp.add_tool(fn)` (skipping `@overload` stubs, class methods, and shadowed parameters), `Annotated`/`Field` descriptions, module-level string/scalar constants and Python type aliases (with cycle guards), TS/JS Zod (`.describe()`, `.int()`, `.enum()`, `.literal()`, `.default()`, multiline), Standard Schema builders (`Valibot`, `ArkType`, `TypeBox`), `fromJsonSchema`/`jsonSchema2020`/`toStandardJsonSchema`, zero-argument and context-only handlers, deprecated `HTTP+SSE` transport usage, `mcpServers` / VS Code `servers` / Claude `~/.claude.json` `projects.*.mcpServers` / direct Codex `config.toml` targets (with JSONC comment/trailing-comma support), and `server.json` Registry manifests.
- **Agent Skills (`SKILL.md` / `agentskills.io`)**: validates `SKILL.md` filename casing (`SKILL_INVALID_FILENAME`), `name` (`<= 64` chars, matches resolved parent directory), `description` (`<= 1024` chars), `compatibility` (`<= 500` chars), `metadata` mappings, boolean extended fields (`disable-model-invocation`, `user-invocable`), English and Chinese boundary cues, URL-decoded relative links, and skips inline code spans and placeholder links such as `[Title](URL)`.
- **Safe Auto-Fix (`lint --fix` / `--dry-run`)**: deterministically normalizes `SKILL.md` `name` (anchored to column 0 in YAML frontmatter) to match a valid parent directory, deletes JSON `outputSchema: null` / `output_schema: null` (scoped cleanly to matching tool objects), and tightens exact empty `{"type": "object"}` schemas (skipping JSONC files and honoring config/baseline ignores).
- **Trigger Collisions (`COLLISION_HIGH`, `COLLISION_MODERATE`)**: pairwise Jaccard + TF-IDF cosine similarity (ASCII + CJK bigrams, opposing-verb CRUD disambiguation), scoped by server/package root by default (`--cross-server-collisions` opt-in), with canonical pair ordering so benign reordering keeps stable fingerprints.
- **Context Budget (`MCP_BLOATED_TOOL_SCHEMA`, `MCP_SERVER_TOKEN_BLOAT`)**: estimates ASCII + CJK catalog tokens, flags bloated individual tool schemas (`> 800` tokens) and server scopes (`> 8,000` tokens), and enforces `--max-catalog-tokens` / `max_catalog_tokens` as an `ERROR`.
- **Regression Diff Gate (`diff`)**: compares eval or lint JSON reports; lint diffs report catalog additions/removals (`tools`/`skills`), annotation changes, and breaking schema changes (`param_removed`, `param_made_required`, `param_type_changed`, `param_default_removed`), gating with `--fail-on error|warning` and emitting `LINT_REGRESSION` (vs `EVAL_REGRESSION`) in diff SARIF output.
- **Directory Hygiene**: skips `tests/`, `test/`, `__tests__/`, `snapshots/`, and `__snapshots__/` fixtures relative to scan root, guards `Path.resolve()` against circular symlink loops across all scanners (`followlinks=False` for repo scans, realpath dedup for `--installed`), caps scanned files at 2 MiB, and preserves dot-prefixed skill paths such as `.claude/skills/`, `.agents/skills/`, `.github/skills/`, `.gemini/skills/`, and `.cursor/skills/`.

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
