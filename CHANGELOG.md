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
