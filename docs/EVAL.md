# Evaluation Suites (`skill-eval.yaml`)

`mcp-skill-gate eval` verifies that Agent Skills and MCP tools actually route cleanly, pass argument checks, respect forbidden-tool rules, and stay within step/cost budgets — offline via recorded JSONL cassettes or live against OpenAI/Anthropic-compatible endpoints.

Scaffold a starter suite with:

```bash
mcp-skill-gate init --eval
```

## Suite Schema

```yaml
version: "1"
name: billing-agent-suite
skills_dir: ./skills       # Optional; errors cleanly if set to a missing path
tools_file: ./tools.json   # Optional; directory or file (.py, .ts/.js, .json)

cases:
  - id: invoice-lookup
    prompt: "Fetch invoice INV-1042 details"
    expected_skill: invoice-extractor
    expected_tools: [lookup_invoice]
    forbidden_tools: [delete_invoice]
    arg_checks:
      lookup_invoice:
        invoice_id:
          regex: "^INV-\\d+$"
    tags: [smoke, billing]
    max_steps: 4
    max_cost_usd: 0.01

  - id: weather-distractor
    prompt: "What is the weather in Tokyo tomorrow?"
    negative: true
    forbidden_tools: [delete_invoice]
    tags: [negative]
```

### Case Fields

- `id` (required): unique case identifier.
- `prompt` (required): user prompt to evaluate.
- `expected_skill` (optional): skill name that must be selected (`null` means no skill assertion).
- `expected_tools` (optional): list of tool names that must be called.
- `forbidden_tools` (optional): list of tool names that must never be called.
- `arg_checks` (optional): mapping of `tool_name -> {arg_name: expected_or_matcher}`.
- `negative` (optional, default `false`): distractor prompt; fails if any skill or tool triggers.
- `max_steps` (optional): maximum allowed total steps (`select_skill` + tool calls).
- `max_cost_usd` (optional): maximum allowed estimated USD cost.
- `tags` (optional): string tags used with `--tag`.
- **Strict suite schema validation:** unknown suite/case keys, overlapping `expected_tools`/`forbidden_tools`, contradictory `negative` cases, empty `arg_checks` tool names, and non-finite `max_cost_usd` values fail validation immediately.

## Flexible `arg_checks` Matchers

Literal values perform exact equality checks (`invoice_id: "INV-1042"`). For resilient LLM evaluation, any expected argument value may also be a matcher mapping containing one or more of:

| Operator | Behavior | Example |
| --- | --- | --- |
| `eq` | Exact equality | `status: { eq: "open" }` |
| `contains` | Substring match (or membership for lists) | `query: { contains: "INV-1042" }` |
| `regex` | Python `re.search` pattern match | `invoice_id: { regex: "^INV-\\d+$" }` |
| `in` | Value is in allowed list | `currency: { in: ["USD", "EUR"] }` |
| `exists` | Key exists and is non-null (`true`/`false`) | `dry_run: { exists: true }` |
| `subset` | Recursive matcher check on nested objects | `filter: { subset: { active: true } }` |

## Backends & Two-Stage Skill Evaluation

- **Backends:**
  - **Offline heuristic (default, zero API key):**
    ```bash
    mcp-skill-gate eval skill-eval.yaml --fail-on-failure
    ```
  - **OpenAI-compatible / Anthropic-compatible:**
    ```bash
    export OPENAI_API_KEY=...
    mcp-skill-gate eval skill-eval.yaml --provider openai --model gpt-4o-mini \
      --cassette eval.cassette.jsonl --mode record --fail-on-failure
    ```
    Override `--api-key-env`, `--model`, `--input-cost-per-1m`, and `--output-cost-per-1m` as needed. Tool schemas sent to live providers automatically strip non-standard `pythonType` metadata, normalize untyped `{}` parameters, and add `"items": {"type": "string"}` to bare array schemas. Transient HTTP `408`/`429`/`5xx`/`529`, timeout, connection reset, and incomplete-read errors retry with exponential backoff. `--mode` requires `--cassette`, and live flags (`--model`, `--base-url`, `--api-key-env`, `--two-stage`, `--timeout`, `--input-cost-per-1m`, `--output-cost-per-1m`) are rejected with `--provider offline`.
  - **Local endpoints (Ollama / vLLM / LM Studio):**
    When `--base-url` targets `localhost`, `127.0.0.1`, `::1`, or `0.0.0.0`, the API key environment variable is optional and the auth header is omitted if unset:
    ```bash
    mcp-skill-gate eval skill-eval.yaml --provider openai \
      --base-url http://127.0.0.1:11434/v1 --model qwen2.5:7b \
      --cassette local.cassette.jsonl --mode update
    ```
- **Two-stage evaluation (`--two-stage`):**
  For live providers when skills are present, Turn 1 sends **only** the `select_skill` router tool with a router system prompt. Turn 2 injects the selected `SKILL.md` body (truncated at 16,000 chars) and exposes only MCP tools so tool selection and argument checks reflect the loaded instructions. Under `--two-stage`, cassette fingerprints hash `SKILL.md` body contents (`body_sha`) so body edits invalidate stale recordings.

## Cassette Modes

| Mode | Hit | Drift / Missing | Use Case |
| --- | --- | --- | --- |
| `record` | Calls backend and overwrites case entry | Calls backend and records | Refresh all recordings |
| `update` | Replays without calling backend (no eager API key check) | Calls backend and updates in place | Incremental update after adding/editing cases |
| `replay` | Replays recorded trace | Errors on drift; calls fallback on miss | Local iteration |
| `strict` | Replays recorded trace | Fails case on drift or miss | Deterministic CI (no API keys) |

Re-recording an existing `case_id` updates the cassette atomically in place and evicts superseded fingerprints so JSONL files never grow unboundedly with duplicate lines.

## Filtering, Reliability (`pass@k` / `pass^k`), and Diffing

- Filter subsets with repeatable `--tag`:
  ```bash
  mcp-skill-gate eval skill-eval.yaml --tag smoke --tag billing
  ```
- Measure nondeterministic reliability with `--runs K`:
  ```bash
  mcp-skill-gate eval skill-eval.yaml --provider openai --runs 3 --json --output candidate.json
  ```
  Reports include `pass_at_k` (fraction of cases passing at least 1 of K runs), `pass_all_k` / `pass^k` (fraction passing all K runs), deduplicated failure messages, and aggregated steps, tokens, and USD cost across all K runs.
- Gate regressions against a committed baseline:
  ```bash
  mcp-skill-gate diff baseline.json candidate.json --fail-on-regression --max-cost-delta-pct 15
  ```
