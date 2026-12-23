"""Configuration loading (.mcp-skill-gate.yaml) and baseline suppression support."""

from __future__ import annotations

import fnmatch
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from mcp_skill_gate.models import Collision, Finding, Report, Severity

CONFIG_FILENAMES = (".mcp-skill-gate.yaml", ".mcp-skill-gate.yml")
SERVER_BOUNDARY_MARKERS = (
    "pyproject.toml",
    "package.json",
    "server.json",
    "mcp.json",
    "Cargo.toml",
    "go.mod",
)
MULTI_SERVER_CONTAINER_DIRS = frozenset({"examples", "example", "snippets", "demos", "demo"})

_VALID_SEVERITIES = {
    "error": Severity.ERROR,
    "warning": Severity.WARNING,
    "info": Severity.INFO,
}

_ALLOWED_CONFIG_KEYS = frozenset(
    {
        "ignore_rules",
        "ignore_paths",
        "severity_overrides",
        "collision_threshold",
        "cross_server_collisions",
        "max_catalog_tokens",
    }
)
_ALLOWED_THRESHOLD_KEYS = frozenset(
    {
        "moderate_jaccard",
        "high_jaccard",
        "moderate_cosine",
        "high_cosine",
    }
)
_MESSAGE_SENSITIVE_RULES = frozenset(
    {
        "MCP_UNTYPED_SCHEMA",
        "MCP_INVALID_HEADER_HINT",
        "SKILL_BROKEN_LINK",
        "SKILL_INVALID_FIELD_TYPE",
        "SEC_HIDDEN_UNICODE",
        "SEC_TOOL_POISONING",
        "SEC_CREDENTIAL_EXFIL",
        "SEC_BROAD_ALLOWED_TOOLS",
        "MCP_CONFIG_HARDCODED_SECRET",
        "MCP_CONFIG_UNPINNED_NPX",
    }
)


class ConfigError(ValueError):
    """Raised when a .mcp-skill-gate.yaml config or baseline file is invalid."""


@dataclass(slots=True)
class GateConfig:
    """Repository-level audit configuration for mcp-skill-gate."""

    ignore_rules: set[str] = field(default_factory=set)
    ignore_paths: list[str] = field(default_factory=list)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    moderate_jaccard: float = 0.28
    high_jaccard: float = 0.45
    moderate_cosine: float = 0.35
    high_cosine: float = 0.55
    cross_server_collisions: bool = False
    max_catalog_tokens: int | None = None
    source_path: str | None = None


def _strip_leading_dot_slash(path_str: str) -> str:
    """Normalize separators and remove leading `./` or `/` without corrupting `.claude/`."""
    s = path_str.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def discover_config_path(target: Path) -> Path | None:
    """Auto-discover .mcp-skill-gate.yaml at the scan root."""
    search_root = target if target.is_dir() else target.parent
    for name in CONFIG_FILENAMES:
        candidate = search_root / name
        if candidate.is_file():
            return candidate
    return None


def _require_threshold(raw: Any, key: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ConfigError(f"Config '{key}' must be a number between 0.0 and 1.0.")
    val = float(raw)
    if not (0.0 <= val <= 1.0):
        raise ConfigError(f"Config '{key}' must be between 0.0 and 1.0, got {val}.")
    return val


def load_config(path: str | Path) -> GateConfig:
    """Load and validate a .mcp-skill-gate.yaml configuration file."""
    cfg_path = Path(path)
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Config file does not exist: {cfg_path}")
    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (UnicodeDecodeError, OSError) as exc:
        raise ConfigError(f"Cannot read config {cfg_path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in config {cfg_path}: {exc}") from exc

    if data is None:
        return GateConfig(source_path=cfg_path.as_posix())
    if not isinstance(data, dict):
        raise ConfigError(f"Config {cfg_path} must be a YAML mapping.")

    unknown_keys = sorted(k for k in data if k not in _ALLOWED_CONFIG_KEYS)
    if unknown_keys:
        allowed = ", ".join(sorted(_ALLOWED_CONFIG_KEYS))
        raise ConfigError(
            f"Unknown config key(s) in {cfg_path}: {', '.join(unknown_keys)}. "
            f"Allowed keys: {allowed}."
        )

    cfg = GateConfig(source_path=cfg_path.as_posix())

    if "ignore_rules" in data:
        rules = data["ignore_rules"]
        if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
            raise ConfigError("Config 'ignore_rules' must be a list of rule ID strings.")
        cfg.ignore_rules = {r.strip() for r in rules if r.strip()}

    if "ignore_paths" in data:
        patterns = data["ignore_paths"]
        if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
            raise ConfigError("Config 'ignore_paths' must be a list of glob pattern strings.")
        cfg.ignore_paths = [p.strip() for p in patterns if p.strip()]

    if "severity_overrides" in data:
        overrides = data["severity_overrides"]
        if not isinstance(overrides, dict):
            raise ConfigError("Config 'severity_overrides' must be a mapping of rule_id: severity.")
        for rule_id, sev_raw in overrides.items():
            if not isinstance(rule_id, str) or not isinstance(sev_raw, str):
                raise ConfigError("Config 'severity_overrides' keys and values must be strings.")
            sev = _VALID_SEVERITIES.get(sev_raw.strip().lower())
            if sev is None:
                raise ConfigError(
                    f"Invalid severity '{sev_raw}' for rule '{rule_id}'. "
                    "Use error, warning, or info."
                )
            cfg.severity_overrides[rule_id.strip()] = sev

    if "collision_threshold" in data:
        thresh = data["collision_threshold"]
        if isinstance(thresh, (int, float)) and not isinstance(thresh, bool):
            val = _require_threshold(thresh, "collision_threshold")
            cfg.moderate_jaccard = val
            cfg.moderate_cosine = val
            cfg.high_jaccard = min(1.0, max(val, cfg.high_jaccard))
            cfg.high_cosine = min(1.0, max(val, cfg.high_cosine))
        elif isinstance(thresh, dict):
            unknown_t = sorted(k for k in thresh if k not in _ALLOWED_THRESHOLD_KEYS)
            if unknown_t:
                allowed_t = ", ".join(sorted(_ALLOWED_THRESHOLD_KEYS))
                raise ConfigError(
                    f"Unknown collision_threshold key(s): {', '.join(unknown_t)}. "
                    f"Allowed keys: {allowed_t}."
                )
            if "moderate_jaccard" in thresh:
                cfg.moderate_jaccard = _require_threshold(
                    thresh["moderate_jaccard"], "collision_threshold.moderate_jaccard"
                )
            if "high_jaccard" in thresh:
                cfg.high_jaccard = _require_threshold(
                    thresh["high_jaccard"], "collision_threshold.high_jaccard"
                )
            if "moderate_cosine" in thresh:
                cfg.moderate_cosine = _require_threshold(
                    thresh["moderate_cosine"], "collision_threshold.moderate_cosine"
                )
            if "high_cosine" in thresh:
                cfg.high_cosine = _require_threshold(
                    thresh["high_cosine"], "collision_threshold.high_cosine"
                )
        else:
            raise ConfigError("Config 'collision_threshold' must be a float or mapping.")

    if cfg.moderate_jaccard > cfg.high_jaccard:
        raise ConfigError(
            f"Config 'collision_threshold.moderate_jaccard' ({cfg.moderate_jaccard}) "
            f"must be <= 'high_jaccard' ({cfg.high_jaccard})."
        )
    if cfg.moderate_cosine > cfg.high_cosine:
        raise ConfigError(
            f"Config 'collision_threshold.moderate_cosine' ({cfg.moderate_cosine}) "
            f"must be <= 'high_cosine' ({cfg.high_cosine})."
        )

    if "cross_server_collisions" in data:
        val = data["cross_server_collisions"]
        if not isinstance(val, bool):
            raise ConfigError("Config 'cross_server_collisions' must be a boolean.")
        cfg.cross_server_collisions = val

    if "max_catalog_tokens" in data:
        raw_max = data["max_catalog_tokens"]
        if raw_max is not None:
            if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max < 1:
                raise ConfigError("Config 'max_catalog_tokens' must be a positive integer.")
            cfg.max_catalog_tokens = raw_max

    return cfg


def path_is_ignored(rel_path: str, patterns: list[str] | None) -> bool:
    """Return True if a POSIX relative path matches any ignore_paths glob pattern."""
    if not patterns:
        return False
    normalized = _strip_leading_dot_slash(rel_path)
    for pattern in patterns:
        pat = _strip_leading_dot_slash(pattern)
        if not pat:
            continue
        if fnmatch.fnmatch(normalized, pat):
            return True
        if pat.startswith("**/"):
            inner_pat = pat[3:]
            if fnmatch.fnmatch(normalized, inner_pat):
                return True
            if inner_pat.endswith("/**"):
                prefix = inner_pat[:-3]
                if normalized == prefix or normalized.startswith(prefix + "/"):
                    return True
        if pat.endswith("/**"):
            prefix = pat[:-3]
            if normalized == prefix or normalized.startswith(prefix + "/"):
                return True
        if pat.endswith("/") and normalized.startswith(pat):
            return True
        if "/" not in pat and any(fnmatch.fnmatch(part, pat) for part in normalized.split("/")):
            return True
    return False


def resolve_server_scope(rel_path: str, root: Path, *, kind: str = "tool") -> str:
    """Infer a stable server/package scope key for a relative file path.

    Prevents unrelated standalone servers inside multi-server repositories
    (such as `examples/` or `packages/`) from colliding with each other.
    """
    normalized = _strip_leading_dot_slash(rel_path)
    if not normalized or normalized == ".":
        return "."

    parts = normalized.split("/")
    abs_file = (root / normalized).resolve() if root.is_dir() else root.resolve()
    root_resolved = root.resolve() if root.is_dir() else root.resolve().parent

    # Walk upward from the file's parent directory looking for a package/server marker
    # strictly inside the scan root.
    current = abs_file.parent
    while current != root_resolved and root_resolved in current.parents:
        if current.name.lower() not in MULTI_SERVER_CONTAINER_DIRS and any(
            (current / marker).exists() for marker in SERVER_BOUNDARY_MARKERS
        ):
            return current.relative_to(root_resolved).as_posix()
        current = current.parent

    # When scanning standalone scripts/manifests inside multi-server container dirs
    # (e.g. examples/), treat each server file as its own scope unless a package marker unified it.
    if kind == "tool" and normalized.endswith(
        (".py", ".json", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
    ):
        root_name = root_resolved.name.lower()
        if root_name in MULTI_SERVER_CONTAINER_DIRS or any(
            p.lower() in MULTI_SERVER_CONTAINER_DIRS for p in parts[:-1]
        ):
            return normalized

    return "."


def finding_fingerprint(finding: Finding) -> str:
    """Compute a stable SHA-256 fingerprint independent of volatile line numbers."""
    detail_key = finding.metadata.get("detail_key") if finding.metadata else None
    key_parts = [
        finding.rule_id,
        _strip_leading_dot_slash(finding.path),
        finding.target or "",
    ]
    if detail_key is not None and str(detail_key) != "":
        key_parts.append(str(detail_key))
    elif not finding.target or finding.rule_id in _MESSAGE_SENSITIVE_RULES:
        key_parts.append(finding.message.strip())
    payload = "|".join(key_parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def write_baseline(path: str | Path, report: Report) -> Path:
    """Write stable finding fingerprints from a Report into a JSON baseline file."""
    out_path = Path(path)
    entries = []
    seen: set[str] = set()
    for finding in sorted(
        report.findings,
        key=lambda f: (f.rule_id, f.path, f.target or "", f.message),
    ):
        fp = finding_fingerprint(finding)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            {
                "fingerprint": fp,
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "path": _strip_leading_dot_slash(finding.path),
                "target": finding.target,
            }
        )

    payload = {
        "tool": "mcp-skill-gate",
        "version": 1,
        "target": report.target,
        "fingerprints": [e["fingerprint"] for e in entries],
        "entries": entries,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out_path


def load_baseline(path: str | Path) -> set[str]:
    """Load suppressed finding fingerprints from a baseline JSON file."""
    bl_path = Path(path)
    if not bl_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {bl_path}")
    try:
        data = json.loads(bl_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, OSError) as exc:
        raise ConfigError(f"Cannot read baseline {bl_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in baseline {bl_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Baseline {bl_path} must be a JSON object.")
    fps = data.get("fingerprints")
    if isinstance(fps, list):
        return {str(fp) for fp in fps if fp}
    entries = data.get("entries")
    if isinstance(entries, list):
        return {
            str(e["fingerprint"])
            for e in entries
            if isinstance(e, dict) and e.get("fingerprint")
        }
    raise ConfigError(f"Baseline {bl_path} is missing 'fingerprints' list.")


def apply_config_and_baseline(
    findings: list[Finding],
    collisions: list[Collision],
    config: GateConfig,
    baseline_fps: set[str] | None = None,
) -> tuple[list[Finding], list[Collision], int]:
    """Filter findings/collisions using config rules, overrides, and baseline fingerprints."""
    filtered_findings: list[Finding] = []
    suppressed = 0

    for finding in findings:
        if path_is_ignored(finding.path, config.ignore_paths):
            continue
        if finding.rule_id in config.ignore_rules:
            continue
        if finding.rule_id in config.severity_overrides:
            finding.severity = config.severity_overrides[finding.rule_id]
        if baseline_fps is not None and finding_fingerprint(finding) in baseline_fps:
            suppressed += 1
            continue
        filtered_findings.append(finding)

    # Always keep collisions aligned with filtered findings (config ignore_rules & baseline).
    active_collision_keys = {
        (f.path, f.target)
        for f in filtered_findings
        if f.category == "conflict" and f.target is not None
    }
    filtered_collisions = [
        col
        for col in collisions
        if not path_is_ignored(col.left_path, config.ignore_paths)
        and not path_is_ignored(col.right_path, config.ignore_paths)
        and (col.left_path, f"{col.left_name} <-> {col.right_name}") in active_collision_keys
    ]

    return filtered_findings, filtered_collisions, suppressed


STARTER_CONFIG_TEMPLATE = """# mcp-skill-gate configuration
# Docs: https://github.com/xiaoyuCR7/mcp-skill-gate

# Rule IDs to silence across the repository (optional).
ignore_rules: []
  # - SKILL_MISSING_BOUNDARIES
  # - MCP_SHORT_DESCRIPTION

# Relative glob patterns to skip when auditing (optional).
ignore_paths: []
  # - "examples/**"
  # - "fixtures/**"

# Override default severity per rule: error | warning | info (optional).
severity_overrides: {}
  # MCP_INVALID_NAME: info

# Trigger collision similarity threshold (0.0 - 1.0).
# Can also be a mapping with moderate_jaccard, high_jaccard, moderate_cosine, high_cosine.
collision_threshold: 0.28

# Set true to flag collisions/duplicates across separate package/server roots.
cross_server_collisions: false
"""
