# mcp-skill-gate

English | [简体中文](README.zh-CN.md)

**Zero-config static lint, security scanner, context token auditor, trigger-conflict detector, deterministic cassette replay, and regression diff gate for MCP Servers & `SKILL.md` Agent Skills.**

[![CI](https://github.com/xiaoyuCR7/mcp-skill-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/xiaoyuCR7/mcp-skill-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Status: v0.1.0](https://img.shields.io/badge/version-0.1.0-purple.svg)](CHANGELOG.md)
[![Runtime Deps: PyYAML Only](https://img.shields.io/badge/runtime-PyYAML%20only-green.svg)](pyproject.toml)

![mcp-skill-gate terminal demo](docs/assets/terminal-demo.svg)

Catch broken `SKILL.md` frontmatter, untyped or unguarded MCP tools, **tool poisoning / hidden Unicode / hardcoded secrets**, **context token bloat**, pairwise trigger collisions, silent skill-routing regressions, and unexpected token/cost spikes **before** they merge to `main` — with zero API keys required for Layer 0 and deterministic JSONL replay.

---

## Why `mcp-skill-gate`?

- **Unified MCP + `SKILL.md` + client config gate**: audits Python MCP, TypeScript/JavaScript MCP, JSON tool manifests, `server.json`, `mcpServers` configs (`.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`), and `SKILL.md` skills in one pass.
- **Built-in static security scanner (51 rules)**: flags Trojan-Source bidi/zero-width/tag Unicode smuggling, `<IMPORTANT>` / prompt-override tool poisoning, cross-tool shadowing, credential exfiltration lures, `curl | sh` pipes, overly broad `allowed-tools`, hardcoded secrets, and unpinned `npx`/`uvx` commands.
- **3-second local machine audit (`--installed`)**: scan `~/.claude/skills`, `~/.codex/skills`, `~/.cursor/skills`, `~/.agents/skills`, and local/desktop MCP configs with one command.
- **Context token footprint & budget gate**: estimates always-loaded catalog tokens across tools and skill frontmatter, ranks the heaviest entries, and gates CI with `--max-catalog-tokens`.
- **Cross-entity trigger-collision detection**: flags overlapping skill–skill, tool–tool, and skill–tool descriptions (ASCII + CJK bigrams) using Jaccard + TF-IDF cosine, scoped per server/package root by default.
- **Deterministic CI replay with drift detection**: record real OpenAI- or Anthropic-compatible responses into append-only JSONL cassettes with `catalog_sha` fingerprinting, then replay strictly offline in CI without API keys.
- **Zero heavy runtime dependencies**: Python stdlib + `PyYAML` only — no Pydantic, no Node runtime, no external CDNs, and zero `<script>` tags in HTML scorecards.

---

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

---

## Quickstart

Once published to PyPI, run directly with `uvx` or install via `pip`:

```bash
uvx mcp-skill-gate lint --installed
# or
pip install mcp-skill-gate
```

Or install from source in editable mode:

```bash
git clone https://github.com/xiaoyuCR7/mcp-skill-gate.git
cd mcp-skill-gate
pip install -e ".[dev]"
```

Run the zero-API-key demo (works from built wheels too — fixtures are bundled inside the package):

```bash
mcp-skill-gate demo --no-color
```

Or run each stage directly:

```bash
# 0. Scaffold a starter .mcp-skill-gate.yaml
mcp-skill-gate init

# 1. Layer 0 static, security & token-budget lint (defaults to `.`)
mcp-skill-gate lint --max-catalog-tokens 8000 --fail-on error

# 2. Audit locally installed Claude Code / Codex / Cursor skills & MCP configs
mcp-skill-gate lint --installed

# 3. Inspect any of the 51 built-in rules (full catalog in docs/RULES.md)
mcp-skill-gate rules --category security
mcp-skill-gate rules --rule SEC_TOOL_POISONING

# 4. Incremental adoption with stable line-independent baselines
mcp-skill-gate lint . --write-baseline .mcp-skill-gate-baseline.json
mcp-skill-gate lint . --baseline .mcp-skill-gate-baseline.json --fail-on error

# 5. Record & strictly replay a deterministic JSONL cassette
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --cassette examples/eval_suite/sample.cassette.jsonl --mode record
mcp-skill-gate eval examples/eval_suite/skill-eval.yaml \
  --cassette examples/eval_suite/sample.cassette.jsonl --mode strict --fail-on-failure

# 6. Compare baseline vs candidate reports and gate on regressions or cost jumps
mcp-skill-gate diff examples/eval_suite/baseline.json examples/eval_suite/candidate.json \
  --max-cost-delta-pct 20 --fail-on-regression
```

Supported `--format` outputs on `lint`, `eval`, and `diff`:
- `terminal` — ANSI summary tables (respects `--no-color`, `--fail-on`, context footprint, and baseline suppressions)
- `json` — deterministic machine-readable JSON (includes `token_budget` breakdown)
- `pr-comment` — GitHub PR Markdown comment table (properly escapes `|` and newlines)
- `junit` — JUnit XML for generic CI runners
- `sarif` — SARIF 2.1.0 for GitHub Code Scanning (with `partialFingerprints`, `fullDescription`, and `helpUri` linking to `docs/RULES.md`)
- `html` — zero-dependency single-file light/dark scorecard with inline SVG bars (zero `<script>`, zero CDN)

---

## Sample CLI Output

### `mcp-skill-gate eval --mode strict` (real output)

```text
mcp-skill-gate Eval Suite: demo-skills-eval  [PASS]
Backend: cassette:strict  |  Duration: 4.1 ms
Cases: 4/4 passed  |  Precision: 1.00  Recall: 1.00  F1: 1.00  FPR: 0.00
Tool Acc: 1.00  |  Steps: 4  Tokens: 210  Cost: $0.000290

CASE                      STATUS   CLS  SKILL                TOOLS                              COST
------------------------- -------- ---- -------------------- ---------------------------- ----------
invoice-extract-positive  PASS     TP   invoice-extractor    —                            $ 0.000076
pdf-merge-positive        PASS     TP   pdf-editor           search_pdf_documents         $ 0.000088
invoice-lookup-id         PASS     TP   —                    invoice_lookup               $ 0.000072
distractor-weather        PASS     TN   —                    —                            $ 0.000054
```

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

---

## Rule Reference & Security Coverage

Browse all **51 registered rules** in [`docs/RULES.md`](docs/RULES.md) or via `mcp-skill-gate rules`:

- **Security (`SEC_*`, `MCP_CONFIG_HARDCODED_SECRET`, `MCP_CONFIG_UNPINNED_NPX`)**: Trojan-Source bidi/zero-width/tag Unicode smuggling, `<IMPORTANT>`/`<SYSTEM>` tool poisoning, prompt override and stealth secrecy directives, cross-tool shadowing, credential exfiltration lures (`~/.ssh`, `~/.aws/credentials`, `.env` + network/encoding actions), `curl | sh` remote pipes, overly broad `allowed-tools` (`*`, `Bash(*)`), plaintext secrets in `mcpServers.env`, and unpinned `npx`/`uvx` commands.
- **MCP (`2026-07-28`)**: validates `title`, `outputSchema` (non-null object), `x-mcp-header`, `annotations` conflicts (`readOnlyHint` vs `destructiveHint`, including Python `ToolAnnotations(...)` calls and dicts), low-level `types.Tool(...)` definitions, zero-argument `{"type": "object", "additionalProperties": false}` schemas, deprecated `HTTP+SSE` transport usage (AST-checked in Python, comment-masked in TS/JS), `mcpServers` config validity/SSE URLs, and `server.json` Registry manifests.
- **Agent Skills (`SKILL.md` / `agentskills.io`)**: validates `SKILL.md` filename casing (`SKILL_INVALID_FILENAME`), `name` (`<= 64` chars, matches parent directory), `description` (`<= 1024` chars), `compatibility` (`<= 500` chars), `metadata` mappings, boolean extended fields (`disable-model-invocation`, `user-invocable`), English and Chinese boundary cues, URL-decoded relative links, and skips inline code spans and placeholder links such as `[Title](URL)`.
- **Context Budget (`MCP_BLOATED_TOOL_SCHEMA`, `MCP_SERVER_TOKEN_BLOAT`)**: estimates ASCII + CJK catalog tokens, flags bloated individual tool schemas (`> 800` tokens) and server scopes (`> 8,000` tokens), and enforces `--max-catalog-tokens` / `max_catalog_tokens` as an `ERROR`.
- **Directory Hygiene**: skips `tests/`, `test/`, `__tests__/`, `snapshots/`, and `__snapshots__/` fixtures during directory scans, enforces symlink-free walking (`followlinks=False`), caps scanned files at 2 MiB, and preserves dot-prefixed skill paths such as `.claude/skills/`, `.agents/skills/`, and `.cursor/skills/`.

---

## Configuration, Baselines & Live Recording

### `.mcp-skill-gate.yaml` (auto-discovered at scan root, or `--config <path>`)

```yaml
ignore_rules:
  - SKILL_MISSING_BOUNDARIES
ignore_paths:
  - "vendor/**"
  - "**/fixtures/**"
severity_overrides:
  MCP_SHORT_DESCRIPTION: info
collision_threshold:
  moderate_jaccard: 0.35
  high_jaccard: 0.55
cross_server_collisions: false
max_catalog_tokens: 12000
```

Unknown config keys and invalid thresholds (`moderate > high`) fail fast with a clear error. By default, trigger collisions and duplicate tool names are scoped per server/package root so multi-server monorepos and `examples/` directories stay clean. Pass `--cross-server-collisions` to opt into monorepo-wide checks.

### Baseline suppression for incremental CI adoption

```bash
# 1. Capture existing findings using stable line-independent fingerprints
mcp-skill-gate lint . --write-baseline .mcp-skill-gate-baseline.json

# 2. Gate CI so only newly introduced issues fail the build
mcp-skill-gate lint . --baseline .mcp-skill-gate-baseline.json --fail-on error
```

### Live eval recording (`eval --mode record`)

Record responses from any OpenAI-compatible or Anthropic-compatible HTTP endpoint using Python's stdlib (`urllib.request`, API keys read strictly from environment variables and never written to cassettes). Built-in list pricing estimates `cost_usd` for common OpenAI/Anthropic models (`--input-cost-per-1m` / `--output-cost-per-1m` override rates for custom endpoints or models), and cassettes embed a `catalog_sha` hash so editing a `SKILL.md` or tool schema triggers drift detection under `--mode strict`:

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

Default live models: `gpt-4o-mini` (OpenAI; `temperature` omitted automatically for `o1*`/`o3*`/`o4*`/`gpt-5*` reasoning models) and `claude-sonnet-4-5` (Anthropic).

---

## Integrations: GitHub Action, `pre-commit` & Official Agent Skill

### GitHub Action (`action.yml`)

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
          baseline: .mcp-skill-gate-baseline.json
          format: sarif
          output: mcp-skill-gate.sarif
          fail-on: error
          step-summary: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-skill-gate.sarif
```

Additional supported Action inputs include `config`, `cross-server-collisions`, `provider`, `model`, `cassette`, `mode`, `candidate`, and `max-cost-delta-pct`. Outputs: `exit-code` and `report-path`. All inputs are passed through environment variables (no shell interpolation in `run:`).

### `pre-commit`

Add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/xiaoyuCR7/mcp-skill-gate
    rev: main
    hooks:
      - id: mcp-skill-gate
```

### Official Agent Skill

Use the bundled dogfood skill [`skills/mcp-skill-gate/SKILL.md`](skills/mcp-skill-gate/SKILL.md) so Claude Code, Codex, and Cursor can automatically invoke `mcp-skill-gate lint`, `--installed`, `rules`, `eval`, and `diff` during development.

---

## Verified External OSS Scans

| Repository | Languages | Tools / Skills | Findings | Collisions | Runtime |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `modelcontextprotocol/typescript-sdk` (full, `5b47fd0`) | TypeScript + `SKILL.md` | 123 tools / 7 skills | 95 | 20 | 1905.0 ms |
| `modelcontextprotocol/servers` (`27190e1`) | TypeScript + Python + `SKILL.md` | 73 tools (54 TS, 19 Py) / 11 skills | 64 | 34 | 871.5 ms |
| `modelcontextprotocol/python-sdk` (`examples/`, `528341b`) | Python | 159 tools | 100 | 58 | 338.4 ms |
| `PrefectHQ/fastmcp` (`examples/`, `786a4db`) | Python + `SKILL.md` | 162 tools / 2 skills | 40 | 26 | 291.1 ms |
| `anthropics/skills` (`719bc4d`) | `SKILL.md` | 20 skills | 16 | 0 | 661.3 ms |

---

## Roadmap

### Shipped in `v0.1.0` & `Unreleased`
- Layer 0 static lint (`SKILL.md`, Python/TS/JS/JSON MCP tools, `server.json`, `mcpServers` configs, Jaccard + TF-IDF trigger collisions with ASCII + CJK bigrams)
- Static security scanner (hidden Unicode, tool poisoning, cross-tool shadowing, credential exfiltration, unsafe shell pipes, broad `allowed-tools`, hardcoded config secrets, unpinned `npx`/`uvx`)
- Context token footprint report, top-5 heaviest entries, and `--max-catalog-tokens` / `max_catalog_tokens` budget gate
- `mcp-skill-gate lint --installed` local agent audit, default `.` target, `mcp-skill-gate rules` CLI, [`docs/RULES.md`](docs/RULES.md), and official skill [`skills/mcp-skill-gate/SKILL.md`](skills/mcp-skill-gate/SKILL.md)
- `.mcp-skill-gate.yaml` config, `mcp-skill-gate init`, baseline suppression, and `.pre-commit-hooks.yaml`
- Pydantic-free YAML eval suite loader (`spec.py`), JSONL cassette recorder/player with `catalog_sha` drift detection (`cassette.py`), OpenAI/Anthropic HTTP recording backends with pricing estimates, and regression diff gate (`diff.py`)
- Reporters: `terminal`, `json`, `pr-comment`, `junit`, `sarif` (with `partialFingerprints` & `helpUri`), `html` (light/dark, inline SVG, zero JS/CDN)
- Hardened composite `action.yml`, wheel-bundled demo fixtures, OS/Python CI matrix, and PyPI Trusted Publishing release workflow

### Planned for `v0.2.0`
- Live MCP stdio/HTTP `RunnerBackend` & schema introspection adapter (covering Go/Rust/Java servers without extra static parsers)
- `mcp-skill-gate lint --fix` safe auto-fixes (name normalization, removing `outputSchema: null`, zero-arg `additionalProperties: false`)
- Optional embedding-based semantic collision scoring behind an extra dependency (`[embeddings]`)

---

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup and checks.
- See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.
- See [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

[MIT](LICENSE) &copy; 2026 Evan A. Xiong (`xiaoyuCR7`).
