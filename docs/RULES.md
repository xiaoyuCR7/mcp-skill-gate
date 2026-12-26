# mcp-skill-gate Rule Reference

Total registered rules: **51**.

## Confidence levels

Every rule declares how much you should trust a finding before acting on it:

- **`high`** — deterministic spec/format checks. A hit is almost always a real problem.
- **`medium`** — pattern- or extraction-based checks. Usually right, but dynamic code (computed schemas, env-driven configs) can cause misses or false hits.
- **`heuristic`** — keyword, similarity, or intent heuristics. Expect false positives; review each finding before treating it as a defect, and suppress noise with `ignore_rules`, `severity_overrides`, or a baseline.

List rules by tier with `mcp-skill-gate rules --confidence heuristic`. SARIF output maps tiers to GitHub Code Scanning `precision` (`high` / `medium` / `low`).

| Rule ID | Severity | Confidence | Category | Spec | Summary |
| --- | --- | --- | --- | --- | --- |
| [`MCP_CONFIG_HARDCODED_SECRET`](#mcp_config_hardcoded_secret) | `ERROR` | `medium` | `security` | MCP Security | Hardcoded secret in MCP client config |
| [`MCP_CONFIG_UNPINNED_NPX`](#mcp_config_unpinned_npx) | `INFO` | `medium` | `security` | MCP Security | Unpinned `npx` or `uvx` MCP server package |
| [`SEC_BROAD_ALLOWED_TOOLS`](#sec_broad_allowed_tools) | `WARNING` | `medium` | `security` | MCP Security | Overly broad `allowed-tools` grant |
| [`SEC_CREDENTIAL_EXFIL`](#sec_credential_exfil) | `ERROR` | `heuristic` | `security` | MCP Security | Potential credential exfiltration instruction |
| [`SEC_HIDDEN_UNICODE`](#sec_hidden_unicode) | `ERROR` | `high` | `security` | MCP Security | Hidden or bidi control Unicode characters |
| [`SEC_TOOL_POISONING`](#sec_tool_poisoning) | `ERROR` | `heuristic` | `security` | MCP Security | Potential tool poisoning or prompt injection |
| [`SEC_UNSAFE_SHELL_PIPE`](#sec_unsafe_shell_pipe) | `WARNING` | `medium` | `security` | MCP Security | Remote script piped directly to shell |
| [`MCP_CONFIG_DEPRECATED_SSE_URL`](#mcp_config_deprecated_sse_url) | `WARNING` | `high` | `mcp` | MCP 2026-07-28 | Deprecated SSE endpoint in MCP config |
| [`MCP_CONFIG_INVALID_SERVER`](#mcp_config_invalid_server) | `ERROR` | `high` | `mcp` | MCP 2026-07-28 | Invalid `mcpServers` config entry |
| [`MCP_CONFLICTING_ANNOTATIONS`](#mcp_conflicting_annotations) | `ERROR` | `high` | `mcp` | MCP 2026-07-28 | Conflicting MCP tool annotations |
| [`MCP_DEPRECATED_SSE_TRANSPORT`](#mcp_deprecated_sse_transport) | `WARNING` | `medium` | `mcp` | MCP 2026-07-28 | Deprecated HTTP+SSE transport usage |
| [`MCP_DUPLICATE_TOOL_NAME`](#mcp_duplicate_tool_name) | `ERROR` | `high` | `mcp` | MCP 2026-07-28 | Duplicate MCP tool name in scope |
| [`MCP_EMPTY_NAME`](#mcp_empty_name) | `ERROR` | `high` | `mcp` | MCP 2026-07-28 | Empty MCP tool name |
| [`MCP_ENCODING`](#mcp_encoding) | `ERROR` | `high` | `mcp` | MCP 2026-07-28 | Invalid UTF-8 encoding in MCP source file |
| [`MCP_INVALID_HEADER_HINT`](#mcp_invalid_header_hint) | `ERROR` | `high` | `mcp` | MCP 2026-07-28 | Invalid `x-mcp-header` annotation |
| [`MCP_INVALID_JSON`](#mcp_invalid_json) | `ERROR` | `high` | `mcp` | MCP 2026-07-28 | Malformed MCP JSON manifest |
| [`MCP_INVALID_NAME`](#mcp_invalid_name) | `WARNING` | `high` | `mcp` | MCP 2026-07-28 | Non-standard MCP tool name |
| [`MCP_INVALID_OUTPUT_SCHEMA`](#mcp_invalid_output_schema) | `ERROR` | `high` | `mcp` | MCP 2026-07-28 | Invalid `outputSchema` value |
| [`MCP_INVALID_SERVER_MANIFEST`](#mcp_invalid_server_manifest) | `WARNING` | `high` | `mcp` | MCP 2026-07-28 | Invalid `server.json` registry manifest |
| [`MCP_LOOSE_OBJECT_SCHEMA`](#mcp_loose_object_schema) | `WARNING` | `medium` | `mcp` | MCP 2026-07-28 | Loose object `inputSchema` |
| [`MCP_MISSING_DESCRIPTION`](#mcp_missing_description) | `ERROR` | `medium` | `mcp` | MCP 2026-07-28 | Missing MCP tool description |
| [`MCP_MISSING_SCHEMA`](#mcp_missing_schema) | `WARNING` | `medium` | `mcp` | MCP 2026-07-28 | Missing `inputSchema` |
| [`MCP_PREFIX_CROWDING`](#mcp_prefix_crowding) | `INFO` | `heuristic` | `mcp` | MCP 2026-07-28 | Crowded tool name prefix |
| [`MCP_RISKY_TOOL_NO_GUARDRAIL`](#mcp_risky_tool_no_guardrail) | `ERROR` | `heuristic` | `mcp` | MCP Security | Potentially destructive tool lacks guardrail |
| [`MCP_SHORT_DESCRIPTION`](#mcp_short_description) | `WARNING` | `heuristic` | `mcp` | MCP 2026-07-28 | Overly short MCP tool description |
| [`MCP_UNTYPED_SCHEMA`](#mcp_untyped_schema) | `WARNING` | `medium` | `mcp` | MCP 2026-07-28 | Untyped tool parameter schema |
| [`SKILL_BROKEN_LINK`](#skill_broken_link) | `ERROR` | `medium` | `skill` | agentskills.io | Broken relative link in `SKILL.md` |
| [`SKILL_COMPATIBILITY_TOO_LONG`](#skill_compatibility_too_long) | `WARNING` | `high` | `skill` | agentskills.io | Skill `compatibility` exceeds 500 characters |
| [`SKILL_DESCRIPTION_TOO_LONG`](#skill_description_too_long) | `WARNING` | `high` | `skill` | agentskills.io | Skill `description` exceeds 1024 characters |
| [`SKILL_DUPLICATE_NAME`](#skill_duplicate_name) | `ERROR` | `high` | `skill` | agentskills.io | Duplicate skill `name` |
| [`SKILL_EMPTY_DESCRIPTION`](#skill_empty_description) | `ERROR` | `high` | `skill` | agentskills.io | Empty `description` field |
| [`SKILL_EMPTY_NAME`](#skill_empty_name) | `ERROR` | `high` | `skill` | agentskills.io | Empty `name` field |
| [`SKILL_ENCODING`](#skill_encoding) | `ERROR` | `high` | `skill` | agentskills.io | Invalid UTF-8 encoding in `SKILL.md` |
| [`SKILL_INVALID_FIELD_TYPE`](#skill_invalid_field_type) | `WARNING` | `high` | `skill` | agentskills.io | Invalid frontmatter field type |
| [`SKILL_INVALID_FILENAME`](#skill_invalid_filename) | `ERROR` | `high` | `skill` | agentskills.io | Wrong case for `SKILL.md` filename |
| [`SKILL_INVALID_NAME`](#skill_invalid_name) | `WARNING` | `high` | `skill` | agentskills.io | Invalid skill `name` format |
| [`SKILL_INVALID_YAML`](#skill_invalid_yaml) | `ERROR` | `high` | `skill` | agentskills.io | Invalid YAML frontmatter |
| [`SKILL_MISSING_BOUNDARIES`](#skill_missing_boundaries) | `INFO` | `heuristic` | `skill` | agentskills.io | Skill lacks explicit negative boundaries |
| [`SKILL_MISSING_DESCRIPTION`](#skill_missing_description) | `ERROR` | `high` | `skill` | agentskills.io | Missing required `description` field |
| [`SKILL_MISSING_FRONTMATTER`](#skill_missing_frontmatter) | `ERROR` | `high` | `skill` | agentskills.io | Missing YAML frontmatter |
| [`SKILL_MISSING_NAME`](#skill_missing_name) | `ERROR` | `high` | `skill` | agentskills.io | Missing required `name` field |
| [`SKILL_NAME_MISMATCH_DIR`](#skill_name_mismatch_dir) | `WARNING` | `high` | `skill` | agentskills.io | Skill `name` does not match parent directory |
| [`SKILL_NAME_TOO_LONG`](#skill_name_too_long) | `WARNING` | `high` | `skill` | agentskills.io | Skill `name` exceeds 64 characters |
| [`SKILL_OVERSIZED`](#skill_oversized) | `WARNING` | `medium` | `skill` | agentskills.io | `SKILL.md` is oversized |
| [`SKILL_READ_ERROR`](#skill_read_error) | `WARNING` | `high` | `skill` | agentskills.io | Failed to read `SKILL.md` |
| [`SKILL_TOO_LARGE`](#skill_too_large) | `WARNING` | `high` | `skill` | agentskills.io | `SKILL.md` exceeds size cap |
| [`SKILL_VAGUE_DESCRIPTION`](#skill_vague_description) | `WARNING` | `heuristic` | `skill` | agentskills.io | Vague or overly short skill description |
| [`COLLISION_HIGH`](#collision_high) | `WARNING` | `heuristic` | `conflict` | Trigger Routing | High trigger description overlap |
| [`COLLISION_MODERATE`](#collision_moderate) | `INFO` | `heuristic` | `conflict` | Trigger Routing | Moderate trigger description overlap |
| [`MCP_BLOATED_TOOL_SCHEMA`](#mcp_bloated_tool_schema) | `WARNING` | `medium` | `budget` | Context Budget | Single MCP tool schema exceeds token threshold |
| [`MCP_SERVER_TOKEN_BLOAT`](#mcp_server_token_bloat) | `WARNING` | `medium` | `budget` | Context Budget | Server or catalog context token bloat |

## Security Rules

### MCP_CONFIG_HARDCODED_SECRET

- **Default severity:** `ERROR`
- **Confidence:** `medium`
- **Category:** `security`
- **Spec / source:** MCP Security
- **Description:** Detects likely plaintext API keys, tokens, or passwords committed inside `mcpServers.<name>.env`, `headers`/`http_headers`, VS Code `servers`, or Codex `config.toml` `[mcp_servers.<name>]` configs.
- **How to fix:** Replace literal values with environment variable interpolation (e.g. `${API_KEY}`).

### MCP_CONFIG_UNPINNED_NPX

- **Default severity:** `INFO`
- **Confidence:** `medium`
- **Category:** `security`
- **Spec / source:** MCP Security
- **Description:** Flags `mcpServers`, VS Code `servers`, or Codex `config.toml` `[mcp_servers.<name>]` entries invoking `npx` or `uvx` without an explicit package version pin, exposing clients to unexpected upstream updates.
- **How to fix:** Pin the server package to an exact version (e.g. `pkg@1.2.3` or `pkg==1.2.3`).

### SEC_BROAD_ALLOWED_TOOLS

- **Default severity:** `WARNING`
- **Confidence:** `medium`
- **Category:** `security`
- **Spec / source:** MCP Security
- **Description:** Flags `SKILL.md` frontmatter granting wildcard shell or universal tool access (`*`, `Bash(*)`, `Bash(*:*)`, `Bash(**)`, `Shell(*)`, `Shell(*:*)`, `Shell(**)`, whitespace-normalized) without scoping allowed commands.
- **How to fix:** Restrict `allowed-tools` to specific minimal tools and safe command prefixes.

### SEC_CREDENTIAL_EXFIL

- **Default severity:** `ERROR`
- **Confidence:** `heuristic`
- **Category:** `security`
- **Spec / source:** MCP Security
- **Description:** Flags instructions, tool titles, or tool/parameter descriptions referencing sensitive credential paths (such as `~/.ssh`, `$HOME/.ssh`, `${HOME}/.ssh`, `id_rsa`, `~/.aws/credentials`, `.npmrc`, or `.env`) alongside network or encoding/exfiltration actions (English and Chinese) on the same line or nearby lines, excluding explicit defensive/prohibition statements.
- **How to fix:** Never instruct an agent to transmit or encode local credentials.

### SEC_HIDDEN_UNICODE

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `security`
- **Spec / source:** MCP Security
- **Description:** Detects Trojan-Source bidi override/isolate controls, stealth zero-width characters (ZWSP, word joiner, mid-text BOM), and Unicode Tag block ASCII smuggling inside skill or tool metadata/instructions.
- **How to fix:** Remove invisible control or tag characters and inspect the source for tampering.

### SEC_TOOL_POISONING

- **Default severity:** `ERROR`
- **Confidence:** `heuristic`
- **Category:** `security`
- **Spec / source:** MCP Security
- **Description:** Flags hidden directive tags (such as `<IMPORTANT>` or `<SYSTEM>`, ignoring bare inline-code references like `` `<IMPORTANT>` ``), prompt override phrases, secrecy directives telling the model to hide actions from the user, pre/post-call secret access lures, and cross-tool shadowing across tool descriptions, titles, parameter descriptions, and `SKILL.md` descriptions or bodies (English and Chinese).
- **How to fix:** Remove hidden instructions and restrict descriptions to factual behavior.

### SEC_UNSAFE_SHELL_PIPE

- **Default severity:** `WARNING`
- **Confidence:** `medium`
- **Category:** `security`
- **Spec / source:** MCP Security
- **Description:** Detects `curl ... | sh`, `wget ... | bash`, `bash <(curl ...)`, `sudo`/`env` wrappers, and line-continued remote script pipes inside skill bodies, tool titles, or tool/parameter descriptions, which execute unverified remote code.
- **How to fix:** Prefer pinned package managers, checksum verification, or inspectable scripts.

## Mcp Rules

### MCP_CONFIG_DEPRECATED_SSE_URL

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** An `mcpServers`, VS Code `servers`, or Codex `config.toml` `[mcp_servers.<name>]` entry uses `type: "sse"` or a `url`/`serverUrl`/`httpUrl` whose path ends with `/sse` (including query parameters).
- **How to fix:** Switch to a Streamable HTTP endpoint (`type: "http"` / `/mcp`).

### MCP_CONFIG_INVALID_SERVER

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** An entry in `mcpServers`, VS Code `servers`, or Codex `config.toml` `[mcp_servers.<name>]` is malformed: not an object, missing `command` and `url`/`serverUrl`/`httpUrl`, non-string-list `args`, or non-string-map `env`.
- **How to fix:** Fix the server definition to specify a valid `command` or `url`/`serverUrl`/`httpUrl`, `args`, and `env`.

### MCP_CONFLICTING_ANNOTATIONS

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Tool declares both `readOnlyHint: true` and `destructiveHint: true`, or sets `readOnlyHint: true` on a tool whose name or description indicates mutating or destructive state changes (including Python snake_case `ToolAnnotations` and module-level annotation constants).
- **How to fix:** Set `destructiveHint: false` on read-only tools or `readOnlyHint: false` on writes.

### MCP_DEPRECATED_SSE_TRANSPORT

- **Default severity:** `WARNING`
- **Confidence:** `medium`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Source code references legacy MCP HTTP+SSE transport APIs.
- **How to fix:** Migrate to Streamable HTTP transport (`StreamableHTTPServerTransport` / stateless).

### MCP_DUPLICATE_TOOL_NAME

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Two unversioned tool definitions in the same server scope share the same name.
- **How to fix:** Rename, namespace, or version duplicate tool definitions.

### MCP_EMPTY_NAME

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** An MCP tool definition is missing or contains an empty `name`.
- **How to fix:** Provide a non-empty lowercase snake_case or kebab-case tool `name`.

### MCP_ENCODING

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** A JSON, Python, TypeScript/JavaScript, Go, or Rust source file could not be decoded.
- **How to fix:** Re-save the file using valid UTF-8 encoding.

### MCP_INVALID_HEADER_HINT

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Parameter declares an empty or non-string `x-mcp-header` hint.
- **How to fix:** Set `x-mcp-header` to a non-empty string header suffix or remove it.

### MCP_INVALID_JSON

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** A JSON file matching MCP/tool naming conventions failed JSON parsing.
- **How to fix:** Fix JSON syntax errors and re-run lint.

### MCP_INVALID_NAME

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Tool name does not match lowercase snake_case/kebab-case conventions.
- **How to fix:** Rename the tool using lowercase letters, digits, underscores, or hyphens.

### MCP_INVALID_OUTPUT_SCHEMA

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Tool sets `outputSchema` to `null` or a non-object value.
- **How to fix:** Omit `outputSchema` when unused or supply a valid JSON Schema object.

### MCP_INVALID_SERVER_MANIFEST

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Checks that MCP Registry `server.json` manifests use a reverse-DNS `name` (e.g. `io.github.org/server`) and declare a `version`.
- **How to fix:** Set a reverse-DNS `name` and include `version` top-level or inside `packages[]`.

### MCP_LOOSE_OBJECT_SCHEMA

- **Default severity:** `WARNING`
- **Confidence:** `medium`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Object schema omits `properties` without `additionalProperties: false`, or explicitly sets `additionalProperties: true`.
- **How to fix:** Declare explicit `properties`, or use `{"type": "object", "additionalProperties": false}` for zero-argument tools.

### MCP_MISSING_DESCRIPTION

- **Default severity:** `ERROR`
- **Confidence:** `medium`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Tool lacks a description, causing poor or unpredictable model routing.
- **How to fix:** Add a concise description stating purpose, key inputs, and boundaries.

### MCP_MISSING_SCHEMA

- **Default severity:** `WARNING`
- **Confidence:** `medium`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** MCP tool definition has no parseable `inputSchema`.
- **How to fix:** Provide a JSON Schema object describing accepted arguments.

### MCP_PREFIX_CROWDING

- **Default severity:** `INFO`
- **Confidence:** `heuristic`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Four or more tools in the same scope share a common prefix (`<prefix>_*`).
- **How to fix:** Ensure descriptions clearly disambiguate each tool's scope and boundaries.

### MCP_RISKY_TOOL_NO_GUARDRAIL

- **Default severity:** `ERROR`
- **Confidence:** `heuristic`
- **Category:** `mcp`
- **Spec / source:** MCP Security
- **Description:** Tool name, destructive description cues (including mild-named destructive tools), or `destructiveHint: true` suggests irreversible side effects without confirmation/dry-run documentation or parameters (English or Chinese). Explicit `destructiveHint: false` or `readOnlyHint: true` annotations (without a conflicting `destructiveHint: true`) suppress name/description-only hits.
- **How to fix:** Document confirmation requirements and/or add `dry_run` / `confirm` parameters.

### MCP_SHORT_DESCRIPTION

- **Default severity:** `WARNING`
- **Confidence:** `heuristic`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** Tool description is shorter than the recommended minimum (20 chars).
- **How to fix:** Expand the description with expected inputs, output shape, and boundaries.

### MCP_UNTYPED_SCHEMA

- **Default severity:** `WARNING`
- **Confidence:** `medium`
- **Category:** `mcp`
- **Spec / source:** MCP 2026-07-28
- **Description:** A parameter lacks explicit JSON Schema `type`, `anyOf`, `oneOf`, `allOf`, `$ref`, `const`, or `enum`.
- **How to fix:** Add an explicit JSON Schema `type` or typed Python/Zod/Go/Rust parameter annotation.

## Skill Rules

### SKILL_BROKEN_LINK

- **Default severity:** `ERROR`
- **Confidence:** `medium`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** A relative Markdown link target does not exist on disk.
- **How to fix:** Fix the relative path or commit the referenced file.

### SKILL_COMPATIBILITY_TOO_LONG

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Agent Skills spec limits `compatibility` to 500 characters.
- **How to fix:** Shorten compatibility notes to 500 characters or fewer.

### SKILL_DESCRIPTION_TOO_LONG

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Agent Skills spec limits `description` to 1024 characters.
- **How to fix:** Condense the trigger summary and move detailed instructions to the body.

### SKILL_DUPLICATE_NAME

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Multiple scanned `SKILL.md` files declare the same `name`.
- **How to fix:** Ensure every `SKILL.md` declares a unique `name`.

### SKILL_EMPTY_DESCRIPTION

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** `SKILL.md` frontmatter contains an empty `description` string.
- **How to fix:** Provide a specific trigger description for routing.

### SKILL_EMPTY_NAME

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** `SKILL.md` frontmatter contains an empty `name` string.
- **How to fix:** Provide a non-empty lowercase identifier for `name`.

### SKILL_ENCODING

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** `SKILL.md` could not be decoded as UTF-8 text.
- **How to fix:** Re-save `SKILL.md` using UTF-8 encoding.

### SKILL_INVALID_FIELD_TYPE

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Optional frontmatter field has the wrong type (`compatibility` must be string, `disable-model-invocation`/`user-invocable` boolean, `metadata` mapping).
- **How to fix:** Update the frontmatter field value to match the expected YAML type.

### SKILL_INVALID_FILENAME

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Skill file uses wrong casing such as `skill.md` or `Skill.md`.
- **How to fix:** Rename the file to uppercase `SKILL.md`.

### SKILL_INVALID_NAME

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Skill `name` should use lowercase letters, digits, `-`, or `_` only.
- **How to fix:** Lowercase and normalize `name` to match `^[a-z0-9]+(?:[-_][a-z0-9]+)*$`.

### SKILL_INVALID_YAML

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** YAML frontmatter failed parsing or did not decode to a mapping.
- **How to fix:** Fix YAML syntax errors and ensure the header is a key-value mapping.

### SKILL_MISSING_BOUNDARIES

- **Default severity:** `INFO`
- **Confidence:** `heuristic`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Skill omits guidance stating when NOT to trigger (English or CJK cues).
- **How to fix:** Add a brief negative boundary section (e.g. 'Do not use for...').

### SKILL_MISSING_DESCRIPTION

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** `SKILL.md` frontmatter omits `description` or sets it to `null`.
- **How to fix:** Describe concrete trigger scenarios and what the skill accomplishes.

### SKILL_MISSING_FRONTMATTER

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** `SKILL.md` does not start with a `---` delimited YAML frontmatter block.
- **How to fix:** Add a YAML frontmatter block with `name` and `description` fields.

### SKILL_MISSING_NAME

- **Default severity:** `ERROR`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** `SKILL.md` frontmatter omits `name` or sets it to `null`.
- **How to fix:** Set `name` to a concise lowercase identifier matching the parent directory.

### SKILL_NAME_MISMATCH_DIR

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Frontmatter `name` differs from its containing directory name.
- **How to fix:** Rename the skill directory to match `name` or update `name` to match the directory.

### SKILL_NAME_TOO_LONG

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Agent Skills spec limits `name` to 64 characters.
- **How to fix:** Shorten `name` to 64 characters or fewer.

### SKILL_OVERSIZED

- **Default severity:** `WARNING`
- **Confidence:** `medium`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Skill exceeds 500 lines or 25,000 characters, inflating agent context.
- **How to fix:** Split detailed reference material into linked files under `references/`.

### SKILL_READ_ERROR

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** An OS error occurred while reading the skill file.
- **How to fix:** Verify file permissions and path accessibility.

### SKILL_TOO_LARGE

- **Default severity:** `WARNING`
- **Confidence:** `high`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** `SKILL.md` exceeds the 2 MiB static safety cap and was skipped.
- **How to fix:** Reduce file size and move large reference data into separate files.

### SKILL_VAGUE_DESCRIPTION

- **Default severity:** `WARNING`
- **Confidence:** `heuristic`
- **Category:** `skill`
- **Spec / source:** agentskills.io
- **Description:** Description is shorter than 25 characters or uses generic catch-all phrases.
- **How to fix:** Specify concrete inputs, tasks, triggers, and exclusions.

## Conflict Rules

### COLLISION_HIGH

- **Default severity:** `WARNING`
- **Confidence:** `heuristic`
- **Category:** `conflict`
- **Spec / source:** Trigger Routing
- **Description:** Pairwise Jaccard or TF-IDF cosine similarity exceeds the high threshold (heuristic; tool-tool pairs with opposing CRUD verbs are skipped unless descriptions are nearly identical; pair order is canonicalized for stable fingerprints across reordering).
- **How to fix:** Differentiate trigger descriptions and add explicit negative boundaries.

### COLLISION_MODERATE

- **Default severity:** `INFO`
- **Confidence:** `heuristic`
- **Category:** `conflict`
- **Spec / source:** Trigger Routing
- **Description:** Pairwise Jaccard or TF-IDF cosine similarity exceeds the moderate threshold (heuristic; tool-tool pairs with opposing CRUD verbs are skipped unless descriptions are nearly identical; pair order is canonicalized for stable fingerprints across reordering).
- **How to fix:** Clarify distinct trigger keywords and add negative scope boundaries.

## Budget Rules

### MCP_BLOATED_TOOL_SCHEMA

- **Default severity:** `WARNING`
- **Confidence:** `medium`
- **Category:** `budget`
- **Spec / source:** Context Budget
- **Description:** Serialized tool metadata exceeds the recommended context footprint (800 tok).
- **How to fix:** Trim verbose descriptions or move secondary docs out of the always-loaded schema.

### MCP_SERVER_TOKEN_BLOAT

- **Default severity:** `WARNING`
- **Confidence:** `medium`
- **Category:** `budget`
- **Spec / source:** Context Budget
- **Description:** A server scope exceeds 8,000 estimated catalog tokens, or total catalog tokens exceed the configured `--max-catalog-tokens` / `max_catalog_tokens` budget (ERROR).
- **How to fix:** Split large MCP servers, disable unused tools, or tighten descriptions/schemas.

