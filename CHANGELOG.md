# Changelog

All notable changes to `mcp-skill-gate` will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Rule confidence tiers** (`high` / `medium` / `heuristic`) on every rule, shown in `mcp-skill-gate rules`, `docs/RULES.md`, rules JSON, and SARIF `precision`; new `mcp-skill-gate rules --confidence <tier>` filter.
- **Empty-scan guidance**: `lint` and `lint --installed` no longer show a green "No static issues detected" when nothing was scanned; they say nothing was checked and (for `--installed`) list every searched location on stderr.
- **Repository configuration** (`.mcp-skill-gate.yaml` / `--config`): supports `ignore_rules`, `ignore_paths` (glob including `**/...` and `.../**`), `severity_overrides`, `collision_threshold`, and `cross_server_collisions`, auto-discovered at the scan root.
- **Baseline suppression** (`--write-baseline`, `--baseline`): writes and loads stable SHA-256 finding fingerprints independent of volatile line-number shifts so CI gates fail only on newly introduced issues.
- **Zero-dependency TypeScript / JavaScript MCP scanner** (`src/mcp_skill_gate/ts_mcp_scanner.py`): extracts `server.registerTool(...)`, `server.tool(...)`, and `ListToolsRequestSchema` handler tools (including local `const` strings/objects/Zod schemas/tool arrays, `z.coerce.*`, `z.date()`, `outputSchema`, and annotations) with `package.json` server scoping while skipping generated and test directories.
- **Zero-dependency live recording backends** (`src/mcp_skill_gate/live_backends.py`): supports `--provider openai` and `--provider anthropic` (OpenAI/Anthropic-compatible HTTP APIs via stdlib `urllib.request`, API keys read strictly from environment variables) with built-in model list pricing and `--input-cost-per-1m` / `--output-cost-per-1m` overrides.
- **Daily-driver onboarding**: added `mcp-skill-gate init` (safe overwrite check with `--force`), `.pre-commit-hooks.yaml`, repo-root `.mcp-skill-gate.yaml`, GitHub issue/PR templates (`bug_report.yml`, `false_positive.yml`), and tag-based Release/PyPI Trusted Publishing workflow (`.github/workflows/release.yml`).
- **CJK trigger & boundary support**: added CJK bigram tokenization in `conflict.py` / `evaluator.py` and Chinese negative boundary cues in `skill_scanner.py`.
- **Single-source version module** (`src/mcp_skill_gate/_version.py`) used across JSON, SARIF, HTML, and CLI outputs.
- **Bundled wheel-safe demo fixtures** (`src/mcp_skill_gate/_demo_data/`), ensuring `mcp-skill-gate demo` works from isolated wheel / `pip` / `uvx` installs without the source repository's `examples/` directory.
- **Cross-platform CI matrix**: expanded `.github/workflows/ci.yml` to Python `3.11`–`3.13` across Ubuntu, macOS, and Windows, plus an isolated wheel smoke test and action dogfooding job.
- **Canonical rule registry & `rules` CLI** (`src/mcp_skill_gate/rules.py`, `docs/RULES.md`): registered all 51 lint/security/conflict/budget rules with default severities, spec references, descriptions, fixes, and SARIF `helpUri` anchors; added `mcp-skill-gate rules [--category ...] [--format terminal|json|markdown] [--rule RULE_ID]`.
- **Static security scanner** (`src/mcp_skill_gate/security_scanner.py`): detects hidden/bidi/Tag Unicode smuggling (`SEC_HIDDEN_UNICODE`), tool poisoning and prompt-injection directives / cross-tool shadowing (`SEC_TOOL_POISONING`), credential exfiltration lures (`SEC_CREDENTIAL_EXFIL`), `curl/wget | sh` pipes (`SEC_UNSAFE_SHELL_PIPE`), and overly broad `allowed-tools` grants (`SEC_BROAD_ALLOWED_TOOLS`).
- **MCP client config (`mcpServers`) auditor** (`src/mcp_skill_gate/mcp_scanner.py`): validates `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, and desktop configs for malformed entries (`MCP_CONFIG_INVALID_SERVER`), hardcoded plaintext secrets without echoing secret values (`MCP_CONFIG_HARDCODED_SECRET`), deprecated SSE URLs (`MCP_CONFIG_DEPRECATED_SSE_URL`), and unpinned `npx`/`uvx` packages (`MCP_CONFIG_UNPINNED_NPX`).
- **Context token footprint & budget gate** (`src/mcp_skill_gate/token_budget.py`): estimates always-loaded ASCII + CJK catalog tokens, surfaces the top 5 heaviest entries across `terminal`, `json`, `pr-comment`, and `html` reports, flags bloated tool schemas (`MCP_BLOATED_TOOL_SCHEMA`) and server scopes (`MCP_SERVER_TOKEN_BLOAT`), and enforces `--max-catalog-tokens` / `max_catalog_tokens`.
- **Local installed agent audit (`--installed`) & default `.` target** (`src/mcp_skill_gate/installed.py`): discovers project-local and user-home Claude Code, Codex, Cursor, and `.agents` skill directories plus MCP client configs, detecting cross-directory duplicate skills, collisions, security risks, and token bloat.
- **Official dogfood skill & README visual**: added [`skills/mcp-skill-gate/SKILL.md`](skills/mcp-skill-gate/SKILL.md) (scanned cleanly by repo self-lint) and [`docs/assets/terminal-demo.svg`](docs/assets/terminal-demo.svg).
- **Safe deterministic auto-fix** (`src/mcp_skill_gate/autofix.py`, `lint --fix` / `--dry-run`): fixes `SKILL_NAME_MISMATCH_DIR`/`SKILL_INVALID_NAME` when parent directory name is valid, deletes JSON `outputSchema: null`, and tightens exact empty `{"type": "object"}` schemas while skipping JSONC files and honoring config/baseline ignores.
- **Inline ignores, `per_file_ignores`, and CLI filters**: added `inline_ignore.py` (`mcp-skill-gate-disable-next-line`, `# mcp-skill-gate: ignore[...]`, `// mcp-skill-gate: ignore[...]`), `per_file_ignores` in `.mcp-skill-gate.yaml`, upward config discovery stopping at `.git`, and `lint` flags `--category`, `--min-severity`, `--min-confidence`, `--fail-on-confidence`, `--fail-on-empty`, and `--markdown`.
- **Eval suite polish & docs** ([`docs/EVAL.md`](docs/EVAL.md)): added `init --eval`, cassette `--mode update` with atomic in-place deduplication, flexible `arg_checks` matchers (`eq`, `contains`, `regex`, `in`, `exists`, `subset`), `--tag` filtering, `--runs` reliability metrics (`pass@k` / `pass^k`), `--two-stage` live skill-body evaluation, HTTP `429`/`5xx` exponential backoff retries, optional API key for local `--base-url` endpoints, and recursive `pythonType` / empty-schema sanitization for live providers.
- **Expanded client & config support**: extended `--installed` to discover VS Code (`.vscode/mcp.json`), Windsurf, Gemini CLI, GitHub Copilot (`.github/skills`), Windows Claude Desktop, Claude `~/.claude.json` `projects.*.mcpServers`, and Codex `~/.codex/config.toml` with symlink deduplication (`npx skills` layout) and per-client isolation; added JSONC comment/trailing-comma parsing for MCP configs.
- **Lint diff gate polish**: added `diff --fail-on error|warning`, catalog token deltas, and detailed new/fixed lint findings across terminal, PR comment, and HTML diff reports.
- **Top-level SDK exports**: exported `GateConfig`, `load_config`, `run_layer0_audit`, `run_installed_audit`, `scan_skills`, `scan_mcp_tools`, `scan_security`, `detect_collisions`, `apply_safe_fixes`, `FixAction`, `FixResult`, `CassetteBackend`, `OpenAICompatibleBackend`, `AnthropicCompatibleBackend`, and `LiveBackendError` from `mcp_skill_gate`.

### Changed
- **README rewritten** around the problem, a 30-second example, and a no-API-key quickstart; live recording moved out of the quickstart; scanner internals moved to `docs/CHECKS.md`. Package, Action, and CLI descriptions now match.
- **Server-scoped collision & duplicate detection**: scopes `MCP_DUPLICATE_TOOL_NAME`, `SKILL_DUPLICATE_NAME`, and pairwise trigger collisions by package/server root (and `examples/*` subpackages) by default with `--cross-server-collisions` opt-in; skips Jest `__tests__` directories and test fixture dirs using relative paths.
- **Noise & precision tuning**: lowered `COLLISION_HIGH` to `WARNING` and `COLLISION_MODERATE` to `INFO`; added CRUD and 32 opposing-verb antonym pairs (e.g. `approve`/`reject`, `enable`/`disable`) in `conflict.py`; tightened JSON tool extraction to avoid unrelated `"tools": [...]` arrays; upgraded `pyproject.toml` status classifier to `4 - Beta` and added `Documentation`/`Changelog` URLs.
- **Actionable fix suggestions & reporter polish**: surfaced concrete `suggestion` hints and confidence tiers across `terminal`, `json`, `pr-comment`, `sarif`, and `html` reports; honored `--fail-on` on lint status badges; displayed baseline `suppressed_count`; escaped Markdown table cells in PR comments; added SARIF `partialFingerprints` and normalized artifact URIs; widened eval terminal case column to avoid truncating IDs.
- **Live model defaults**: updated default Anthropic model to `claude-sonnet-4-5` and omitted `temperature` for OpenAI reasoning models (`o1*`, `o3*`, `o4*`, `gpt-5*`).
- **Early path filtering & strict config validation**: applied `ignore_paths` inside scanners before parsing/duplicate detection, rejected unknown config keys and inverted thresholds (`moderate > high`), and kept `report.collisions` aligned when collision rules are ignored via `ignore_rules`.
- **Cassette drift protection**: added `catalog_sha` (SHA-256 of scanned skill/tool definitions) to cassette request fingerprints so editing `SKILL.md` or tool schemas fails `--mode strict` replay instead of silently passing stale recordings.
- **Demo fixture accuracy**: renamed `examples/demo_skills/clean_invoice/` to `invoice-extractor/` for zero-warning `agentskills.io` parity, corrected `examples/eval_suite/candidate.json` summary metrics, and re-recorded `sample.cassette.jsonl`.
- **Documentation & hook polish**: reorganized `README.md` / `README.zh-CN.md` with synchronized roadmaps, refreshed OSS scan benchmarks, removed `always_run: true` and hardcoded `.` from `.pre-commit-hooks.yaml`, and added `jsx`.

### Fixed
- **`demo` and `lint` crashed on every run** (`TypeError: scan_ts_js_mcp_files() got an unexpected keyword argument 'ignore_paths'`). Restored the TS/JS scanner features accidentally removed in an earlier cleanup: `ignore_paths`, object spreads, `const` tool arrays, `outputSchema`, regex-literal handling, and comment-masked SSE detection.
- Fixed security bypass where `SEC_CREDENTIAL_EXFIL` could miss payloads inside inline backticks or fenced bash blocks; added English/Chinese poisoning and defensive-context patterns, recursive parameter description checks, and exact line numbers for `SEC_HIDDEN_UNICODE`, `SEC_UNSAFE_SHELL_PIPE`, and `SKILL_BROKEN_LINK`.
- Fixed Python AST scanner resolving module-level string constants, `Annotated[..., Field(description=...)]` and default `Field(description=...)`, `mcp.add_tool(fn)`, and skipping bare `@tool` decorators in non-MCP LangChain/CrewAI/PydanticAI modules.
- Fixed TS/JS scanner handling Zod `.describe()`, multiline `z\n  .enum(...)`, `fromJsonSchema`/`jsonSchema2020`/`zodToJsonSchema`/`toJsonSchema`/`toStandardJsonSchema`, Valibot/ArkType/TypeBox object builders with type inference, spread props (`...mirroredInHeader`), plain-object `enum`/`anyOf`/`oneOf`/`$ref`/`x-mcp-header`/`additionalProperties`, and zero-arg / context-only handlers omitting `inputSchema`.
- Fixed `SKILL_NAME_MISMATCH_DIR` inconsistency across directory/file/parent targets, `TEST_FIXTURE_DIRS` falsely skipping projects nested inside an ancestor dir named `test/`, and `MCP_RISKY_TOOL_NO_GUARDRAIL` respecting `destructiveHint: false` / `readOnlyHint: true`.
- Fixed `.lstrip("./")` corrupting dot-prefixed paths such as `.claude/skills/...`, `.agents/skills/...`, and `.cursor/skills/...` in `config.py`.
- Fixed `finding_fingerprint` and `diff_lint_reports` colliding when multiple findings share the same `rule_id`, `path`, and `target` (e.g. multiple untyped params on one tool or multiple broken links in one `SKILL.md`).
- Fixed `MCP_RISKY_TOOL_NO_GUARDRAIL` substring false positives (e.g. `rag_retrieval` matching `eval`, `dropdown` matching `drop`, `swipe` matching `wipe`) by switching to identifier-token and phrase matching.
- Fixed Python AST type mapping for generic containers (`list[str]` → `array`, `dict[str, int]` → `object`), `Optional`/`Union`/`Annotated`, forward-ref strings, `posonlyargs`/`kwonlyargs`, `Context`-annotated parameters, `@mcp.tool(annotations=...)` dicts and `ToolAnnotations(...)` calls, and low-level `types.Tool(...)` calls.
- Fixed deprecated SSE transport false positives in Python comments/docstrings (AST-based check) and TS/JS comments (comment-masked check), and added exact line numbers in both scanners.
- Fixed TS/JS regex literals containing quotes (e.g. `s.replace(/'/g, "")`) breaking delimiter matching and dropping tools inside handlers.
- Fixed `SKILL.md` inline backtick links (`` `[Guide](missing.md)` ``) being flagged as broken, added URL decoding for `%20` relative links, and detected wrong-case `skill.md` filenames (`SKILL_INVALID_FILENAME`).
- Fixed tool-only eval cases missing expected tools being classified as `tn` instead of `fn`, skewing `trigger_recall`, and raised `FileNotFoundError` when explicit `skills_dir`/`tools_file` in `skill-eval.yaml` does not exist.
- Fixed `diff_eval_reports` ignoring newly added failing cases and returning a fake `100.0%` delta when baseline cost is `$0.00`.
- Fixed CLI `--output` / `--html` failing when parent directories do not yet exist and caught `OSError` cleanly.
- Filtered pure numeric/date tokens (e.g. `2026`, `07`, `28`) out of trigger-collision tokenization, recognized `@mcp.tool(version=...)` during duplicate-name checks, stabilized collision/HTML tie-breaker sorting, and hardened file walking (`followlinks=False`, 2 MiB size cap, binary null-byte skip, CRLF normalization).
- Resolved module-level Python `input_schema`/`output_schema` dict constants in low-level `types.Tool(...)` calls, TS/JS backtick template literals with `${CONST}` string interpolation, and TS/JS `{ ...config }` object spreads in `registerTool` and `ListToolsRequestSchema` handlers.

### Security
- Hardened `action.yml` against GitHub Actions shell injection by passing all `${{ inputs.* }}` and `${{ github.action_path }}` strictly through `env:` variables; removed redundant `pip install --upgrade pip`, added `config`/`baseline`/`cross-server-collisions`/`category`/`min-severity`/`fail-on-empty`/`min-confidence`/`fail-on-confidence`/`max-catalog-tokens`/`html`/`provider`/`model`/`two-stage`/`tag`/`runs`/`step-summary` inputs, printed sidecar Markdown summaries when `output` is set, and exposed `exit-code` and `report-path` outputs.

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
