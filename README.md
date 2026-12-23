# mcp-skill-gate

English | [简体中文](README.zh-CN.md)

**Zero-config static lint, trigger-conflict detector, deterministic cassette replay, and regression diff gate for MCP Servers & `SKILL.md` Agent Skills.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Status: v0.1.0](https://img.shields.io/badge/version-0.1.0-purple.svg)](CHANGELOG.md)
[![Runtime Deps: PyYAML Only](https://img.shields.io/badge/runtime-PyYAML%20only-green.svg)](pyproject.toml)

Catch broken `SKILL.md` frontmatter, untyped or unguarded MCP tools, pairwise trigger collisions, silent skill-routing regressions, and unexpected token/cost spikes **before** they merge to `main` — with zero API keys required for Layer 0 and deterministic JSONL replay.

---

## Architecture

```text
                ┌──────────────────────────┐
  SKILL.md ───► │  Layer 0: Static Audit   │ ──► findings, collisions, SARIF / HTML
  MCP tools ──► │  (lint & conflict.py)    │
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

---

## Quickstart

Install locally in editable mode:

```bash
git clone https://github.com/xiaoyuCR7/mcp-skill-gate.git
cd mcp-skill-gate
pip install -e ".[dev]"
```

Run the zero-API-key demo (executes Layer 0 static lint, sample YAML eval suite, and a simulated baseline-vs-candidate regression diff in under 1 second):

```bash
mcp-skill-gate demo --no-color
```

Or run each stage directly:

```bash
# 0. Scaffold a starter .mcp-skill-gate.yaml (3-line daily adoption)
mcp-skill-gate init

# 1. Layer 0 static lint (Python + TS/JS MCP tools + SKILL.md) & baseline
mcp-skill-gate lint . --write-baseline .mcp-skill-gate.baseline.json
mcp-skill-gate lint . --baseline .mcp-skill-gate.baseline.json --fail-on error

# 2. Record & strictly replay a deterministic JSONL cassette
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --cassette examples/eval_suite/sample.cassette.jsonl --mode record
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --cassette examples/eval_suite/sample.cassette.jsonl --mode strict --fail-on-failure

# 3. Compare baseline vs candidate reports and gate on regressions or cost jumps
mcp-skill-gate diff examples/eval_suite/baseline.json examples/eval_suite/candidate.json \
  --max-cost-delta-pct 20 --fail-on-regression
```

Supported `--format` outputs on `lint`, `eval`, and `diff`:
- `terminal` — ANSI summary tables (respects `--no-color`)
- `json` — deterministic machine-readable JSON
- `pr-comment` — GitHub PR Markdown comment table
- `junit` — JUnit XML for generic CI runners
- `sarif` — SARIF 2.1.0 for GitHub Code Scanning
- `html` — zero-dependency single-file light/dark scorecard with inline SVG bars (zero `<script>`, zero CDN)

---

## Sample CLI Output

### `mcp-skill-gate diff` (real output)

```text
mcp-skill-gate Regression Diff (eval)  [REGRESSION]
Baseline: baseline.json  ->  Candidate: candidate.json
New failures: 1  |  New passes: 0  |  Routing changes: 1  |  Arg mutations: 0
Steps: 6 -> 8 (+2)  |  Tokens: 236 -> 318 (+82)
Cost:  $0.000332 -> $0.000462 (+0.000130 (+39.2%))

Gate Verdict Reasons:
  - 1 newly failing case(s): pdf-merge-positive
  - Cost delta +39.2% exceeds max threshold +20.0%

Routing Changes:
  ~ pdf-merge-positive [skill]: 'pdf-editor' -> 'pdf-toolkit'
```

### `mcp-skill-gate eval --mode strict` (real output)

```text
mcp-skill-gate Eval Suite: demo-skills-eval  [PASS]
Backend: cassette:strict  |  Duration: 1.7 ms
Cases: 4/4 passed  |  Precision: 1.00  Recall: 1.00  F1: 1.00  FPR: 0.00
Tool Acc: 1.00  |  Steps: 4  Tokens: 210  Cost: $0.000290

CASE                     STATUS   CLS  SKILL                TOOLS                              COST
------------------------ -------- ---- -------------------- ---------------------------- ----------
invoice-extract-positiv  PASS     TP   invoice-extractor    —                            $ 0.000076
pdf-merge-positive       PASS     TP   pdf-editor           search_pdf_documents         $ 0.000088
invoice-lookup-id        PASS     TP   —                    invoice_lookup               $ 0.000072
distractor-weather       PASS     TN   —                    —                            $ 0.000054
```

---

## GitHub Action Usage

Use the bundled composite `action.yml` in any repository:

```yaml
name: Skill & MCP Gate
on: [pull_request]

jobs:
  eval-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: xiaoyuCR7/mcp-skill-gate@main  # pin to @v0.1.0 once the release tag is published
        with:
          command: lint
          target: .
          format: sarif
          output: mcp-skill-gate.sarif
          fail-on: error
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-skill-gate.sarif
```

---

## Roadmap

### Shipped in `v0.1.0`
- Layer 0 static lint (`SKILL.md`, Python/JSON MCP tools, Jaccard + TF-IDF trigger collisions)
- Pydantic-free YAML eval suite loader & validator (`spec.py`)
- Append-only JSONL cassette recorder & player (`cassette.py`) with SHA-256 request fingerprinting and field-level drift diffs
- Deterministic `OfflineHeuristicBackend`, `CassetteBackend`, and pluggable `RunnerBackend` protocol (`evaluator.py`)
- Baseline-vs-candidate regression diff gate (`diff.py`) with `--fail-on-regression` and `--max-cost-delta-pct`
- Reporters: `terminal`, `json`, `pr-comment`, `junit`, `sarif`, `html` (light/dark, inline SVG, zero JS/CDN)
- Composite `action.yml` and bundled `examples/`

### Planned for `v0.2.0`
- Built-in live `RunnerBackend` adapters for OpenAI, Anthropic, and live MCP stdio/HTTP servers (recording directly into JSONL cassettes)
- Optional embedding-based semantic collision scoring behind an extra dependency (`[embeddings]`)
- `mcp-skill-gate init` scaffolding command

---

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup and checks.
- See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.
- See [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

[MIT](LICENSE) &copy; 2026 Evan A. Xiong (`xiaoyuCR7`).

## Spec Support (Late 2026)

- **MCP (`2026-07-28`)**: validates `title`, `outputSchema` (non-null object), `x-mcp-header`, `annotations` conflicts (`readOnlyHint` vs `destructiveHint`), recommended zero-argument `{"type": "object", "additionalProperties": false}` input schemas, deprecated `HTTP+SSE` transport idioms (prefer Streamable HTTP), and `server.json` Registry manifests.
- **Agent Skills (`SKILL.md` / `agentskills.io`)**: validates `name` (`<= 64` chars, matches parent directory), `description` (`<= 1024` chars), `compatibility` (`<= 500` chars), `metadata` mappings, boolean extended fields (`disable-model-invocation`, `user-invocable`), and skips markdown template placeholder links such as `[Title](URL)`.
- **Directory Hygiene**: skips `tests/`, `test/`, `snapshots/`, and `__snapshots__/` JSON fixture files during directory MCP scans so test snapshots do not collide with production tool definitions.
---

## Configuration, Baselines & Live Recording

### `.mcp-skill-gate.yaml` (auto-discovered at scan root, or `--config <path>`)

```yaml
ignore_rules:
  - SKILL_MISSING_BOUNDARIES
ignore_paths:
  - "vendor/**"
severity_overrides:
  MCP_SHORT_DESCRIPTION: info
collision_threshold:
  moderate_jaccard: 0.35
  high_jaccard: 0.55
cross_server_collisions: false
```

By default, trigger collisions and duplicate tool names are scoped per server/package root so multi-server monorepos and `examples/` directories stay clean. Pass `--cross-server-collisions` to opt into monorepo-wide checks.

### Baseline suppression for incremental CI adoption

```bash
# 1. Capture existing findings using stable line-independent fingerprints
mcp-skill-gate lint . --write-baseline .mcp-skill-gate-baseline.json

# 2. Gate CI so only newly introduced issues fail the build
mcp-skill-gate lint . --baseline .mcp-skill-gate-baseline.json --fail-on error
```

### Live eval recording (`eval --mode record`)

Record responses from any OpenAI-compatible or Anthropic-compatible HTTP endpoint using Python's stdlib (`urllib.request`, API keys read strictly from environment variables and never written to cassettes), then replay strictly offline in CI:

```bash
export OPENAI_API_KEY="sk-..."
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --provider openai --model gpt-4o-mini \
  --cassette eval.cassette.jsonl --mode record

# Strict offline replay in CI (zero API keys needed)
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --provider openai --model gpt-4o-mini \
  --cassette eval.cassette.jsonl --mode strict --fail-on-failure
```

Install via `pipx` / `uvx` once published, or build locally with `python3 -m build`:

```bash
pip install .
# or build wheel + sdist
python3 -m build
```

---

## Daily Adoption with `pre-commit`

Add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/xiaoyuCR7/mcp-skill-gate
    rev: main
    hooks:
      - id: mcp-skill-gate
```

---

## Verified External OSS Scans

**Current Core & Language Scope:** Static lint, trigger-collision detection, and baseline CI gating run with zero API keys across **Python MCP**, **TypeScript/JavaScript MCP**, and **`SKILL.md`**. Go/Rust scanners and live stdio/HTTP MCP server adapters are planned.

| Repository | Languages | Tools / Skills | Findings | Collisions | Runtime |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `modelcontextprotocol/typescript-sdk` (full) | TypeScript + `SKILL.md` | 123 tools / 7 skills | 95 | 20 | 421.3 ms |
| `modelcontextprotocol/servers` `v2.9.0` | TypeScript + Python + `SKILL.md` | 73 tools (54 TS, 19 Py) / 11 skills | 67 | 34 | 198.5 ms |
| `modelcontextprotocol/python-sdk` (`examples/`) | Python | 119 tools | 77 | 56 | 100.0 ms |
| `PrefectHQ/fastmcp` (`examples/`) | Python + `SKILL.md` | 162 tools / 2 skills | 40 | 26 | 103.0 ms |
| `anthropics/skills` | `SKILL.md` | 20 skills | 16 | 0 | 205.1 ms |
