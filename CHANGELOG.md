# Changelog

All notable changes to `skill-eval-gate` will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-23

### Added
- **Layer 0 static lint & conflict detection** (`lint`): scans `SKILL.md` frontmatter/boundaries/broken links, Python & JSON MCP tool schemas, and flags pairwise Jaccard + TF-IDF cosine trigger collisions.
- **YAML eval suite loader & validator** (`src/skill_eval_gate/spec.py`): Pydantic-free `skill-eval.yaml` parser supporting `expected_skill`, `expected_tools`, `forbidden_tools`, `arg_checks`, `negative` distractors, `max_steps`, and `max_cost_usd`.
- **Append-only JSONL cassette recorder & player** (`src/skill_eval_gate/cassette.py`): canonical JSON SHA-256 request fingerprinting with `record`, `replay`, and `strict` modes plus field-level drift diagnostics.
- **Deterministic eval runner** (`src/skill_eval_gate/evaluator.py`): pluggable `RunnerBackend` protocol, zero-API-key `OfflineHeuristicBackend`, and `CassetteBackend` reporting precision/recall/F1, false-positive rate, tool accuracy, steps, tokens, and USD cost.
- **Regression diff gate** (`src/skill_eval_gate/diff.py` & `diff` CLI command): compares `baseline.json` vs `candidate.json` (eval or lint reports), catching newly failing triggers, newly passing fixes, routing changes, argument mutations, and cost delta % thresholds (`--fail-on-regression`, `--max-cost-delta-pct`).
- **Expanded reporters**: terminal tables, JSON, GitHub PR Markdown comment (`pr-comment`), JUnit XML, SARIF 2.1.0, and zero-dependency light/dark HTML scorecards with inline SVG bars (zero `<script>`, zero CDN).
- **Composite GitHub Action** (`action.yml`) and bundled `examples/eval_suite/` fixtures.
- **Full zero-API-key `demo` command**: runs Layer 0 lint, sample eval suite, and baseline-vs-candidate regression diff in under 1 second.
