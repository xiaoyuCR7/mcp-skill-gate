"""Canonical registry and documentation renderers for all mcp-skill-gate lint rules."""

from __future__ import annotations

from dataclasses import dataclass, replace

from mcp_skill_gate.models import Severity

_CATEGORY_ORDER = ("security", "mcp", "skill", "conflict", "budget")
_DOCS_BASE_URL = "https://github.com/xiaoyuCR7/mcp-skill-gate/blob/main/docs/RULES.md"

_RESET = "\033[0m"
_BOLD = "\033[1m"
_RED = "\033[31m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"
_DIM = "\033[2m"


@dataclass(frozen=True, slots=True)
class RuleDef:
    """Metadata describing a single static audit rule."""

    rule_id: str
    default_severity: Severity
    category: str
    title: str
    description: str
    fix: str
    spec_ref: str
    confidence: str = "high"


# Confidence tiers tell users how much to trust a finding before acting on it:
# - high:      deterministic spec/format checks; a hit is almost always a real problem.
# - medium:    pattern- or extraction-based checks; usually right, but dynamic code
#              (computed schemas, env-driven configs) can cause misses or false hits.
# - heuristic: keyword, similarity, or intent heuristics; expect false positives and
#              review each finding before treating it as a defect.
CONFIDENCE_LEVELS: tuple[str, ...] = ("high", "medium", "heuristic")

CONFIDENCE_RANK: dict[str, int] = {"heuristic": 1, "medium": 2, "high": 3}

# SARIF `precision` values used by GitHub Code Scanning.
SARIF_PRECISION: dict[str, str] = {"high": "high", "medium": "medium", "heuristic": "low"}

_MEDIUM_CONFIDENCE_RULES = frozenset(
    {
        "SEC_UNSAFE_SHELL_PIPE",
        "SEC_BROAD_ALLOWED_TOOLS",
        "MCP_CONFIG_HARDCODED_SECRET",
        "MCP_CONFIG_UNPINNED_NPX",
        "MCP_MISSING_DESCRIPTION",
        "MCP_MISSING_SCHEMA",
        "MCP_LOOSE_OBJECT_SCHEMA",
        "MCP_UNTYPED_SCHEMA",
        "MCP_DEPRECATED_SSE_TRANSPORT",
        "MCP_BLOATED_TOOL_SCHEMA",
        "MCP_SERVER_TOKEN_BLOAT",
        "SKILL_OVERSIZED",
        "SKILL_BROKEN_LINK",
    }
)

_HEURISTIC_RULES = frozenset(
    {
        "SEC_TOOL_POISONING",
        "SEC_CREDENTIAL_EXFIL",
        "MCP_RISKY_TOOL_NO_GUARDRAIL",
        "MCP_SHORT_DESCRIPTION",
        "MCP_PREFIX_CROWDING",
        "SKILL_VAGUE_DESCRIPTION",
        "SKILL_MISSING_BOUNDARIES",
        "COLLISION_HIGH",
        "COLLISION_MODERATE",
    }
)


def _confidence_for(rule_id: str) -> str:
    if rule_id in _HEURISTIC_RULES:
        return "heuristic"
    if rule_id in _MEDIUM_CONFIDENCE_RULES:
        return "medium"
    return "high"


_RULE_LIST: tuple[RuleDef, ...] = (
    # Security (7)
    RuleDef(
        rule_id="SEC_HIDDEN_UNICODE",
        default_severity=Severity.ERROR,
        category="security",
        title="Hidden or bidi control Unicode characters",
        description=(
            "Detects Trojan-Source bidi override/isolate controls, stealth zero-width "
            "characters (ZWSP, word joiner, mid-text BOM), and Unicode Tag block ASCII "
            "smuggling inside skill or tool metadata/instructions."
        ),
        fix="Remove invisible control or tag characters and inspect the source for tampering.",
        spec_ref="MCP Security",
    ),
    RuleDef(
        rule_id="SEC_TOOL_POISONING",
        default_severity=Severity.ERROR,
        category="security",
        title="Potential tool poisoning or prompt injection",
        description=(
            "Flags hidden directive tags (such as `<IMPORTANT>` or `<SYSTEM>`, ignoring bare "
            "inline-code references like `` `<IMPORTANT>` ``), prompt override phrases, secrecy "
            "directives telling the model to hide actions from the user, pre/post-call secret "
            "access lures, and cross-tool shadowing across tool descriptions, titles, parameter "
            "descriptions, and `SKILL.md` descriptions or bodies (English and Chinese)."
        ),
        fix="Remove hidden instructions and restrict descriptions to factual behavior.",
        spec_ref="MCP Security",
    ),
    RuleDef(
        rule_id="SEC_CREDENTIAL_EXFIL",
        default_severity=Severity.ERROR,
        category="security",
        title="Potential credential exfiltration instruction",
        description=(
            "Flags instructions, tool titles, or tool/parameter descriptions referencing sensitive "
            "credential paths (such as `~/.ssh`, `$HOME/.ssh`, `${HOME}/.ssh`, `id_rsa`, "
            "`~/.aws/credentials`, `.npmrc`, or `.env`) alongside network or encoding/exfiltration "
            "actions (English and Chinese) on the same line or nearby lines, excluding explicit "
            "defensive/prohibition statements."
        ),
        fix="Never instruct an agent to transmit or encode local credentials.",
        spec_ref="MCP Security",
    ),
    RuleDef(
        rule_id="SEC_UNSAFE_SHELL_PIPE",
        default_severity=Severity.WARNING,
        category="security",
        title="Remote script piped directly to shell",
        description=(
            "Detects `curl ... | sh`, `wget ... | bash`, `bash <(curl ...)`, `sudo`/`env` "
            "wrappers, and line-continued remote script pipes inside skill bodies, tool titles, "
            "or tool/parameter descriptions, which execute unverified remote code."
        ),
        fix="Prefer pinned package managers, checksum verification, or inspectable scripts.",
        spec_ref="MCP Security",
    ),
    RuleDef(
        rule_id="SEC_BROAD_ALLOWED_TOOLS",
        default_severity=Severity.WARNING,
        category="security",
        title="Overly broad `allowed-tools` grant",
        description=(
            "Flags `SKILL.md` frontmatter granting wildcard shell or universal tool access "
            "(`*`, `Bash(*)`, `Bash(*:*)`, `Bash(**)`, `Shell(*)`, `Shell(*:*)`, `Shell(**)`, "
            "whitespace-normalized) without scoping allowed commands."
        ),
        fix="Restrict `allowed-tools` to specific minimal tools and safe command prefixes.",
        spec_ref="MCP Security",
    ),
    RuleDef(
        rule_id="MCP_CONFIG_HARDCODED_SECRET",
        default_severity=Severity.ERROR,
        category="security",
        title="Hardcoded secret in MCP client config",
        description=(
            "Detects likely plaintext API keys, tokens, or passwords committed inside "
            "`mcpServers.<name>.env`, `headers`/`http_headers`, VS Code `servers`, or Codex "
            "`config.toml` `[mcp_servers.<name>]` configs."
        ),
        fix="Replace literal values with environment variable interpolation (e.g. `${API_KEY}`).",
        spec_ref="MCP Security",
    ),
    RuleDef(
        rule_id="MCP_CONFIG_UNPINNED_NPX",
        default_severity=Severity.INFO,
        category="security",
        title="Unpinned `npx` or `uvx` MCP server package",
        description=(
            "Flags `mcpServers`, VS Code `servers`, or Codex `config.toml` "
            "`[mcp_servers.<name>]` entries invoking `npx` or `uvx` without an explicit "
            "package version pin, exposing clients to unexpected upstream updates."
        ),
        fix="Pin the server package to an exact version (e.g. `pkg@1.2.3` or `pkg==1.2.3`).",
        spec_ref="MCP Security",
    ),
    # MCP (19)
    RuleDef(
        rule_id="MCP_ENCODING",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Invalid UTF-8 encoding in MCP source file",
        description=(
            "A JSON, Python, TypeScript/JavaScript, Go, or Rust source file could not be decoded."
        ),
        fix="Re-save the file using valid UTF-8 encoding.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_INVALID_JSON",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Malformed MCP JSON manifest",
        description="A JSON file matching MCP/tool naming conventions failed JSON parsing.",
        fix="Fix JSON syntax errors and re-run lint.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_INVALID_SERVER_MANIFEST",
        default_severity=Severity.WARNING,
        category="mcp",
        title="Invalid `server.json` registry manifest",
        description=(
            "Checks that MCP Registry `server.json` manifests use a reverse-DNS `name` "
            "(e.g. `io.github.org/server`) and declare a `version`."
        ),
        fix="Set a reverse-DNS `name` and include `version` top-level or inside `packages[]`.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_EMPTY_NAME",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Empty MCP tool name",
        description="An MCP tool definition is missing or contains an empty `name`.",
        fix="Provide a non-empty lowercase snake_case or kebab-case tool `name`.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_INVALID_NAME",
        default_severity=Severity.WARNING,
        category="mcp",
        title="Non-standard MCP tool name",
        description="Tool name does not match lowercase snake_case/kebab-case conventions.",
        fix="Rename the tool using lowercase letters, digits, underscores, or hyphens.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_MISSING_DESCRIPTION",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Missing MCP tool description",
        description="Tool lacks a description, causing poor or unpredictable model routing.",
        fix="Add a concise description stating purpose, key inputs, and boundaries.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_SHORT_DESCRIPTION",
        default_severity=Severity.WARNING,
        category="mcp",
        title="Overly short MCP tool description",
        description="Tool description is shorter than the recommended minimum (20 chars).",
        fix="Expand the description with expected inputs, output shape, and boundaries.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_MISSING_SCHEMA",
        default_severity=Severity.WARNING,
        category="mcp",
        title="Missing `inputSchema`",
        description="MCP tool definition has no parseable `inputSchema`.",
        fix="Provide a JSON Schema object describing accepted arguments.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_LOOSE_OBJECT_SCHEMA",
        default_severity=Severity.WARNING,
        category="mcp",
        title="Loose object `inputSchema`",
        description=(
            "Object schema omits `properties` without `additionalProperties: false`, or "
            "explicitly sets `additionalProperties: true`."
        ),
        fix=(
            "Declare explicit `properties`, or use "
            '`{"type": "object", "additionalProperties": false}` for zero-argument tools.'
        ),
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_UNTYPED_SCHEMA",
        default_severity=Severity.WARNING,
        category="mcp",
        title="Untyped tool parameter schema",
        description=(
            "A parameter lacks explicit JSON Schema `type`, `anyOf`, `oneOf`, `allOf`, `$ref`, "
            "`const`, or `enum`."
        ),
        fix="Add an explicit JSON Schema `type` or typed Python/Zod/Go/Rust parameter annotation.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_INVALID_HEADER_HINT",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Invalid `x-mcp-header` annotation",
        description="Parameter declares an empty or non-string `x-mcp-header` hint.",
        fix="Set `x-mcp-header` to a non-empty string header suffix or remove it.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_INVALID_OUTPUT_SCHEMA",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Invalid `outputSchema` value",
        description="Tool sets `outputSchema` to `null` or a non-object value.",
        fix="Omit `outputSchema` when unused or supply a valid JSON Schema object.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_CONFLICTING_ANNOTATIONS",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Conflicting MCP tool annotations",
        description=(
            "Tool declares both `readOnlyHint: true` and `destructiveHint: true`, or sets "
            "`readOnlyHint: true` on a tool whose name or description indicates mutating or "
            "destructive state changes (including Python snake_case `ToolAnnotations` and "
            "module-level annotation constants)."
        ),
        fix="Set `destructiveHint: false` on read-only tools or `readOnlyHint: false` on writes.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_RISKY_TOOL_NO_GUARDRAIL",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Potentially destructive tool lacks guardrail",
        description=(
            "Tool name, destructive description cues (including mild-named destructive tools), "
            "or `destructiveHint: true` suggests irreversible side effects without "
            "confirmation/dry-run documentation or parameters (English or Chinese). Explicit "
            "`destructiveHint: false` or `readOnlyHint: true` annotations (without a conflicting "
            "`destructiveHint: true`) suppress name/description-only hits."
        ),
        fix="Document confirmation requirements and/or add `dry_run` / `confirm` parameters.",
        spec_ref="MCP Security",
    ),
    RuleDef(
        rule_id="MCP_DEPRECATED_SSE_TRANSPORT",
        default_severity=Severity.WARNING,
        category="mcp",
        title="Deprecated HTTP+SSE transport usage",
        description="Source code references legacy MCP HTTP+SSE transport APIs.",
        fix="Migrate to Streamable HTTP transport (`StreamableHTTPServerTransport` / stateless).",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_DUPLICATE_TOOL_NAME",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Duplicate MCP tool name in scope",
        description=(
            "Two unversioned tool definitions in the same server scope share the same name."
        ),
        fix="Rename, namespace, or version duplicate tool definitions.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_PREFIX_CROWDING",
        default_severity=Severity.INFO,
        category="mcp",
        title="Crowded tool name prefix",
        description="Four or more tools in the same scope share a common prefix (`<prefix>_*`).",
        fix="Ensure descriptions clearly disambiguate each tool's scope and boundaries.",
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_CONFIG_INVALID_SERVER",
        default_severity=Severity.ERROR,
        category="mcp",
        title="Invalid `mcpServers` config entry",
        description=(
            "An entry in `mcpServers`, VS Code `servers`, or Codex `config.toml` "
            "`[mcp_servers.<name>]` is malformed: not an object, missing `command` and "
            "`url`/`serverUrl`/`httpUrl`, non-string-list `args`, or non-string-map `env`."
        ),
        fix=(
            "Fix the server definition to specify a valid `command` or "
            "`url`/`serverUrl`/`httpUrl`, `args`, and `env`."
        ),
        spec_ref="MCP 2026-07-28",
    ),
    RuleDef(
        rule_id="MCP_CONFIG_DEPRECATED_SSE_URL",
        default_severity=Severity.WARNING,
        category="mcp",
        title="Deprecated SSE endpoint in MCP config",
        description=(
            "An `mcpServers`, VS Code `servers`, or Codex `config.toml` "
            '`[mcp_servers.<name>]` entry uses `type: "sse"` or a '
            "`url`/`serverUrl`/`httpUrl` whose path ends with `/sse` (including query parameters)."
        ),
        fix='Switch to a Streamable HTTP endpoint (`type: "http"` / `/mcp`).',
        spec_ref="MCP 2026-07-28",
    ),
    # Skill (21)
    RuleDef(
        rule_id="SKILL_TOO_LARGE",
        default_severity=Severity.WARNING,
        category="skill",
        title="`SKILL.md` exceeds size cap",
        description="`SKILL.md` exceeds the 2 MiB static safety cap and was skipped.",
        fix="Reduce file size and move large reference data into separate files.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_ENCODING",
        default_severity=Severity.ERROR,
        category="skill",
        title="Invalid UTF-8 encoding in `SKILL.md`",
        description="`SKILL.md` could not be decoded as UTF-8 text.",
        fix="Re-save `SKILL.md` using UTF-8 encoding.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_READ_ERROR",
        default_severity=Severity.WARNING,
        category="skill",
        title="Failed to read `SKILL.md`",
        description="An OS error occurred while reading the skill file.",
        fix="Verify file permissions and path accessibility.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_INVALID_FILENAME",
        default_severity=Severity.ERROR,
        category="skill",
        title="Wrong case for `SKILL.md` filename",
        description="Skill file uses wrong casing such as `skill.md` or `Skill.md`.",
        fix="Rename the file to uppercase `SKILL.md`.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_MISSING_FRONTMATTER",
        default_severity=Severity.ERROR,
        category="skill",
        title="Missing YAML frontmatter",
        description="`SKILL.md` does not start with a `---` delimited YAML frontmatter block.",
        fix="Add a YAML frontmatter block with `name` and `description` fields.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_INVALID_YAML",
        default_severity=Severity.ERROR,
        category="skill",
        title="Invalid YAML frontmatter",
        description="YAML frontmatter failed parsing or did not decode to a mapping.",
        fix="Fix YAML syntax errors and ensure the header is a key-value mapping.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_MISSING_NAME",
        default_severity=Severity.ERROR,
        category="skill",
        title="Missing required `name` field",
        description="`SKILL.md` frontmatter omits `name` or sets it to `null`.",
        fix="Set `name` to a concise lowercase identifier matching the parent directory.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_EMPTY_NAME",
        default_severity=Severity.ERROR,
        category="skill",
        title="Empty `name` field",
        description="`SKILL.md` frontmatter contains an empty `name` string.",
        fix="Provide a non-empty lowercase identifier for `name`.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_INVALID_NAME",
        default_severity=Severity.WARNING,
        category="skill",
        title="Invalid skill `name` format",
        description="Skill `name` should use lowercase letters, digits, `-`, or `_` only.",
        fix="Lowercase and normalize `name` to match `^[a-z0-9]+(?:[-_][a-z0-9]+)*$`.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_NAME_TOO_LONG",
        default_severity=Severity.WARNING,
        category="skill",
        title="Skill `name` exceeds 64 characters",
        description="Agent Skills spec limits `name` to 64 characters.",
        fix="Shorten `name` to 64 characters or fewer.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_NAME_MISMATCH_DIR",
        default_severity=Severity.WARNING,
        category="skill",
        title="Skill `name` does not match parent directory",
        description="Frontmatter `name` differs from its containing directory name.",
        fix="Rename the skill directory to match `name` or update `name` to match the directory.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_DUPLICATE_NAME",
        default_severity=Severity.ERROR,
        category="skill",
        title="Duplicate skill `name`",
        description="Multiple scanned `SKILL.md` files declare the same `name`.",
        fix="Ensure every `SKILL.md` declares a unique `name`.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_MISSING_DESCRIPTION",
        default_severity=Severity.ERROR,
        category="skill",
        title="Missing required `description` field",
        description="`SKILL.md` frontmatter omits `description` or sets it to `null`.",
        fix="Describe concrete trigger scenarios and what the skill accomplishes.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_EMPTY_DESCRIPTION",
        default_severity=Severity.ERROR,
        category="skill",
        title="Empty `description` field",
        description="`SKILL.md` frontmatter contains an empty `description` string.",
        fix="Provide a specific trigger description for routing.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_VAGUE_DESCRIPTION",
        default_severity=Severity.WARNING,
        category="skill",
        title="Vague or overly short skill description",
        description="Description is shorter than 25 characters or uses generic catch-all phrases.",
        fix="Specify concrete inputs, tasks, triggers, and exclusions.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_DESCRIPTION_TOO_LONG",
        default_severity=Severity.WARNING,
        category="skill",
        title="Skill `description` exceeds 1024 characters",
        description="Agent Skills spec limits `description` to 1024 characters.",
        fix="Condense the trigger summary and move detailed instructions to the body.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_INVALID_FIELD_TYPE",
        default_severity=Severity.WARNING,
        category="skill",
        title="Invalid frontmatter field type",
        description=(
            "Optional frontmatter field has the wrong type (`compatibility` must be string, "
            "`disable-model-invocation`/`user-invocable` boolean, `metadata` mapping)."
        ),
        fix="Update the frontmatter field value to match the expected YAML type.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_COMPATIBILITY_TOO_LONG",
        default_severity=Severity.WARNING,
        category="skill",
        title="Skill `compatibility` exceeds 500 characters",
        description="Agent Skills spec limits `compatibility` to 500 characters.",
        fix="Shorten compatibility notes to 500 characters or fewer.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_MISSING_BOUNDARIES",
        default_severity=Severity.INFO,
        category="skill",
        title="Skill lacks explicit negative boundaries",
        description="Skill omits guidance stating when NOT to trigger (English or CJK cues).",
        fix="Add a brief negative boundary section (e.g. 'Do not use for...').",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_OVERSIZED",
        default_severity=Severity.WARNING,
        category="skill",
        title="`SKILL.md` is oversized",
        description="Skill exceeds 500 lines or 25,000 characters, inflating agent context.",
        fix="Split detailed reference material into linked files under `references/`.",
        spec_ref="agentskills.io",
    ),
    RuleDef(
        rule_id="SKILL_BROKEN_LINK",
        default_severity=Severity.ERROR,
        category="skill",
        title="Broken relative link in `SKILL.md`",
        description="A relative Markdown link target does not exist on disk.",
        fix="Fix the relative path or commit the referenced file.",
        spec_ref="agentskills.io",
    ),
    # Conflict (2)
    RuleDef(
        rule_id="COLLISION_HIGH",
        default_severity=Severity.WARNING,
        category="conflict",
        title="High trigger description overlap",
        description=(
            "Pairwise Jaccard or TF-IDF cosine similarity exceeds the high threshold "
            "(heuristic; tool-tool pairs with opposing CRUD verbs are skipped unless "
            "descriptions are nearly identical; pair order is canonicalized for stable "
            "fingerprints across reordering)."
        ),
        fix="Differentiate trigger descriptions and add explicit negative boundaries.",
        spec_ref="Trigger Routing",
    ),
    RuleDef(
        rule_id="COLLISION_MODERATE",
        default_severity=Severity.INFO,
        category="conflict",
        title="Moderate trigger description overlap",
        description=(
            "Pairwise Jaccard or TF-IDF cosine similarity exceeds the moderate threshold "
            "(heuristic; tool-tool pairs with opposing CRUD verbs are skipped unless "
            "descriptions are nearly identical; pair order is canonicalized for stable "
            "fingerprints across reordering)."
        ),
        fix="Clarify distinct trigger keywords and add negative scope boundaries.",
        spec_ref="Trigger Routing",
    ),
    # Budget (2)
    RuleDef(
        rule_id="MCP_BLOATED_TOOL_SCHEMA",
        default_severity=Severity.WARNING,
        category="budget",
        title="Single MCP tool schema exceeds token threshold",
        description="Serialized tool metadata exceeds the recommended context footprint (800 tok).",
        fix="Trim verbose descriptions or move secondary docs out of the always-loaded schema.",
        spec_ref="Context Budget",
    ),
    RuleDef(
        rule_id="MCP_SERVER_TOKEN_BLOAT",
        default_severity=Severity.WARNING,
        category="budget",
        title="Server or catalog context token bloat",
        description=(
            "A server scope exceeds 8,000 estimated catalog tokens, or total catalog tokens "
            "exceed the configured `--max-catalog-tokens` / `max_catalog_tokens` budget (ERROR)."
        ),
        fix="Split large MCP servers, disable unused tools, or tighten descriptions/schemas.",
        spec_ref="Context Budget",
    ),
)

RULES: dict[str, RuleDef] = {
    rule.rule_id: replace(rule, confidence=_confidence_for(rule.rule_id)) for rule in _RULE_LIST
}


def get_rule(rule_id: str) -> RuleDef | None:
    """Return the RuleDef for a rule_id, or None if unknown."""
    return RULES.get(rule_id)


def confidence_for_rule(rule_id: str) -> str:
    """Return the confidence tier for a rule_id (defaulting to 'medium' if unknown)."""
    rule = RULES.get(rule_id)
    return rule.confidence if rule is not None else "medium"


def rule_help_uri(rule_id: str) -> str:
    """Return the canonical GitHub documentation anchor URL for a rule."""
    return f"{_DOCS_BASE_URL}#{rule_id.lower()}"


def list_rules(category: str | None = None, confidence: str | None = None) -> list[RuleDef]:
    """Return registered rules deterministically sorted by category order then rule_id."""
    rank = {name: idx for idx, name in enumerate(_CATEGORY_ORDER)}
    filtered = [
        rule
        for rule in RULES.values()
        if (category is None or rule.category == category.lower())
        and (confidence is None or rule.confidence == confidence.lower())
    ]
    return sorted(filtered, key=lambda r: (rank.get(r.category, 99), r.rule_id))


def render_rules_markdown(rules: list[RuleDef] | None = None) -> str:
    """Render rule reference documentation as GitHub-flavored Markdown."""
    selected = list_rules() if rules is None else rules
    lines = [
        "# mcp-skill-gate Rule Reference",
        "",
        f"Total registered rules: **{len(selected)}**.",
        "",
        "## Confidence levels",
        "",
        "Every rule declares how much you should trust a finding before acting on it:",
        "",
        "- **`high`** — deterministic spec/format checks. A hit is almost always a real problem.",
        "- **`medium`** — pattern- or extraction-based checks. Usually right, but dynamic code "
        "(computed schemas, env-driven configs) can cause misses or false hits.",
        "- **`heuristic`** — keyword, similarity, or intent heuristics. Expect false positives; "
        "review each finding before treating it as a defect, and suppress noise with "
        "`ignore_rules`, `severity_overrides`, or a baseline.",
        "",
        "List rules by tier with `mcp-skill-gate rules --confidence heuristic`. "
        "SARIF output maps tiers to GitHub Code Scanning `precision` "
        "(`high` / `medium` / `low`).",
        "",
        "| Rule ID | Severity | Confidence | Category | Spec | Summary |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in selected:
        anchor = r.rule_id.lower()
        lines.append(
            f"| [`{r.rule_id}`](#{anchor}) | `{r.default_severity.value.upper()}` | "
            f"`{r.confidence}` | `{r.category}` | {r.spec_ref} | {r.title} |"
        )

    current_cat: str | None = None
    for r in selected:
        if r.category != current_cat:
            current_cat = r.category
            lines.extend(["", f"## {current_cat.title()} Rules"])
        lines.extend(
            [
                "",
                f"### {r.rule_id}",
                "",
                f"- **Default severity:** `{r.default_severity.value.upper()}`",
                f"- **Confidence:** `{r.confidence}`",
                f"- **Category:** `{r.category}`",
                f"- **Spec / source:** {r.spec_ref}",
                f"- **Description:** {r.description}",
                f"- **How to fix:** {r.fix}",
            ]
        )
    lines.append("")
    return "\n".join(lines)


def render_rules_terminal(rules: list[RuleDef], *, color: bool = True) -> str:
    """Render a compact terminal listing of rules."""
    if not rules:
        return "No matching rules."
    lines = [f"mcp-skill-gate Rules ({len(rules)} total)", ""]
    sev_color = {
        Severity.ERROR: _RED,
        Severity.WARNING: _YELLOW,
        Severity.INFO: _BLUE,
    }
    for r in rules:
        badge_raw = r.default_severity.value.upper().ljust(7)
        if color:
            badge = f"{sev_color[r.default_severity]}{badge_raw}{_RESET}"
            rid = f"{_BOLD}{r.rule_id}{_RESET}"
            fix = f"{_DIM}          Fix: {r.fix}{_RESET}"
        else:
            badge = badge_raw
            rid = r.rule_id
            fix = f"          Fix: {r.fix}"
        lines.append(f"  {badge} {rid}  [{r.category}]  (confidence: {r.confidence})  {r.title}")
        lines.append(f"          {r.description}")
        lines.append(fix)
    return "\n".join(lines)
