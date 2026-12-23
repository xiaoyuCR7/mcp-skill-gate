# Changelog

All notable changes to `mcp-skill-gate` will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-23

### Added
- **Layer 0 static lint & conflict detection** (`lint`): scans `SKILL.md` frontmatter/boundaries/broken links, Python & JSON MCP tool schemas, and flags pairwise Jaccard + TF-IDF cosine trigger collisions.
- **YAML eval suite loader & validator** (`src/mcp_skill_gate/spec.py`): Pydantic-free `skill-eval.yaml` parser supporting `expected_skill`, `expected_tools`, `forbidden_tools`, `arg_checks`, `negative` distractors, `max_steps`, and `max_cost_usd`.
- **Append-only JSONL cassette recorder & player** (`src/mcp_skill_gate/cassette.py`): canonical JSON SHA-256 request fingerprinting with `record`, `replay`, and `strict` modes plus field-level drift diagnostics.
- **Deterministic eval runner** (`src/mcp_skill_gate/evaluator.py`): pluggable `RunnerBackend` protocol, zero-API-key `OfflineHeuristicBackend`, and `CassetteBackend` reporting precision/recall/F1, false-positive rate, tool accuracy, steps, tokens, and USD cost.
- **Regression diff gate** (`src/mcp_skill_gate/diff.py` & `diff` CLI command): compares `baseline.json` vs `candidate.json` (eval or lint reports), catching newly failing triggers, newly passing fixes, routing changes, argument mutations, and cost delta % thresholds (`--fail-on-regression`, `--max-cost-delta-pct`).
- **Expanded reporters**: terminal tables, JSON, GitHub PR Markdown comment (`pr-comment`), JUnit XML, SARIF 2.1.0, and zero-dependency light/dark HTML scorecards with inline SVG bars (zero `<script>`, zero CDN).
- **Composite GitHub Action** (`action.yml`) and bundled `examples/eval_suite/` fixtures.
- **Full zero-API-key `demo` command**: runs Layer 0 lint, sample eval suite, and baseline-vs-candidate regression diff in under 1 second.

### Changed
- Renamed package, CLI entrypoint, and action from `skill-eval-gate` (`skill_eval_gate`) to `mcp-skill-gate` (`mcp_skill_gate`).
- Aligned `SKILL.md` checks with late-2026 `agentskills.io` and Claude Code conventions (`name <= 64` chars, parent directory match, `description <= 1024` chars, `compatibility <= 500` chars, boolean validation for `disable-model-invocation` / `user-invocable`, `metadata` mapping check, and `MAX_SKILL_CHARS = 25000`).
- Aligned MCP checks with the `2026-07-28` specification (`title`, valid zero-arg `{"type": "object", "additionalProperties": false}` schemas, non-null object `outputSchema`, non-empty `x-mcp-header` annotations, conflicting `readOnlyHint`/`destructiveHint` annotations, deprecated `HTTP+SSE` transport warnings, and `server.json` manifest validation).

### Fixed
- Skipped markdown template placeholder links (`[Title](URL)`, `<url>`, `path/to/...`) in `SKILL_BROKEN_LINK` checks.
- Skipped `tests/` and `snapshots/` JSON fixture files during directory MCP scans to prevent snapshot collisions with production tools.
- Fixed Python annotation type mapping to match exact type tokens instead of substring checks.
## [Unreleased]

### Added
- **Repository configuration** (`.mcp-skill-gate.yaml` / `--config`): supports `ignore_rules`, `ignore_paths` (glob), `severity_overrides`, `collision_threshold`, and `cross_server_collisions`, auto-discovered at the scan root.
- **Baseline suppression** (`--write-baseline`, `--baseline`): writes and loads stable SHA-256 finding fingerprints independent of volatile line-number shifts so CI gates fail only on newly introduced issues.
- **Zero-dependency live recording backends** (`src/mcp_skill_gate/live_backends.py`): supports `--provider openai` and `--provider anthropic` (OpenAI/Anthropic-compatible HTTP APIs via stdlib `urllib.request`, API keys read strictly from environment variables) to record real responses into deterministic JSONL cassettes for strict offline CI replay.

### Changed
- **Server-scoped collision & duplicate detection**: scopes `MCP_DUPLICATE_TOOL_NAME` and pairwise trigger collisions by package/server root by default (with `--cross-server-collisions` opt-in), skips Jest `__tests__` directories, and refines generic boilerplate stopwords.

### Fixed
- Treated container directories (`examples/`, `snippets/`, `demos/`) with a shared `pyproject.toml` as multi-server containers so independent snippet scripts do not falsely collide with each other.
- **Zero-dependency TypeScript / JavaScript MCP scanner** (`src/mcp_skill_gate/ts_mcp_scanner.py`): extracts `server.registerTool(...)`, `server.tool(...)`, and `ListToolsRequestSchema` handler tools with local `const` resolution, Zod `z.object(...)` schema parsing, string concatenation, annotations, `SSEServerTransport` deprecation warnings, and `package.json` server scoping while skipping `node_modules/`, `dist/`, `build/`, `.next/`, `coverage/`, `*.d.ts`, and `*.min.js`.
- **Daily-driver onboarding**: added `mcp-skill-gate init` (safe overwrite check with `--force`) and `.pre-commit-hooks.yaml`.
- **Defensive hardening**: safe symlink-free walking (`os.walk(followlinks=False)`), 2 MiB file size cap, binary null-byte skip, CRLF normalization, UTF-8/`OSError` clean CLI errors, deterministic report ordering, and non-dict JSON root guards in `diff`.
- **Determinism & accuracy fixes**: filtered pure numeric/date tokens (e.g. `2026`, `07`, `28`) out of trigger-collision tokenization, recognized `@mcp.tool(version=...)` during duplicate-name checks (eliminating false positives on FastMCP versioned tools), added exact line numbers to `MCP_DEPRECATED_SSE_TRANSPORT` in Python and TS/JS, and stabilized collision/HTML tie-breaker sorting.
- **Actionable fix suggestions**: surfaced concrete `suggestion` hints across `terminal`, `json`, `pr-comment`, `sarif`, and `html` reports.
