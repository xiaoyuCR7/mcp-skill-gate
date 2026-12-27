"""Static scanners for JSON/JSONC tool manifests, MCP client configs, and Codex TOML."""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
import urllib.parse
from pathlib import Path
from typing import Any

from mcp_skill_gate.config import path_is_ignored
from mcp_skill_gate.models import Finding, Severity, ToolSpec
from mcp_skill_gate.scanners.base import (
    MAX_SOURCE_BYTES,
    TEST_FIXTURE_DIRS,
    ScanResult,
    display_path,
    is_test_relative_path,
    iter_source_files,
    read_text_safe,
)

REVERSE_DNS_SERVER_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+/[a-zA-Z0-9._-]+$")

_SECRET_PREFIX_RE = re.compile(
    r"^(?:sk-|sk_live_|ghp_|gho_|github_pat_|xoxb-|xoxp-|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})"
)
_SENSITIVE_ENV_SEGMENTS = frozenset({"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "APIKEY"})
_PLACEHOLDER_MARKERS = (
    "your_",
    "your-",
    "placeholder",
    "example",
    "changeme",
    "xxx",
    "redacted",
    "dummy",
    "test",
    "fake",
)
_UVX_VALUE_FLAGS = frozenset(
    {
        "--from",
        "-p",
        "--package",
        "--python",
        "--with",
        "--with-requirements",
        "--with-editable",
        "--index-url",
        "--extra-index-url",
        "--index",
        "--default-index",
        "--find-links",
        "--cache-dir",
        "--config-file",
        "--directory",
        "--project",
        "--exclude-newer",
        "--resolution",
        "--prerelease",
        "--python-preference",
    }
)
_NPX_VALUE_FLAGS = frozenset(
    {
        "--package",
        "-p",
        "--registry",
        "--cache",
        "--userconfig",
        "--prefix",
        "--workspace",
        "-w",
        "-c",
        "--call",
    }
)
_HEADER_SECRET_SEGMENTS = frozenset(
    {"AUTHORIZATION", "API", "KEY", "TOKEN", "SECRET", "PASS", "PASSWORD", "AUTH"}
)
_AUTH_SCHEME_RE = re.compile(r"^(?:Bearer|Token|Basic)\s+", re.IGNORECASE)
_JSONC_CONFIG_NAMES = frozenset({".mcp.json", "mcp.json", "settings.json", "mcp_config.json"})
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _sanitize_json_surrogates(value: Any) -> Any:
    if isinstance(value, str):
        return _SURROGATE_RE.sub("\ufffd", value)
    if isinstance(value, list):
        return [_sanitize_json_surrogates(item) for item in value]
    if isinstance(value, dict):
        return {
            _sanitize_json_surrogates(k): _sanitize_json_surrogates(v) for k, v in value.items()
        }
    return value


class _NonStandardJsonConstantError(ValueError):
    """Raised when JSON/JSONC contains non-standard NaN, Infinity, or -Infinity."""


def _reject_non_finite_json(token: str) -> Any:
    raise _NonStandardJsonConstantError(f"Non-standard JSON constant: {token}")


def _strip_jsonc(raw: str) -> str:
    """Strip // and /* */ comments and trailing commas from JSONC text."""
    out: list[str] = []
    n = len(raw)
    i = 0
    in_str = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                if raw[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    # Remove trailing commas before } or ] outside strings
    res: list[str] = []
    in_str = False
    i = 0
    m = len(cleaned)
    while i < m:
        ch = cleaned[i]
        if in_str:
            res.append(ch)
            if ch == "\\" and i + 1 < m:
                res.append(cleaned[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            res.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and cleaned[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < m and cleaned[j] in ("}", "]"):
                i += 1
                continue
        res.append(ch)
        i += 1
    return "".join(res)


def _looks_like_mcp_tool_dict(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    return "name" in obj and any(
        k in obj
        for k in ("inputSchema", "input_schema", "outputSchema", "output_schema", "annotations")
    )


def _extract_json_tools(data: Any, filename: str = "") -> list[dict[str, Any]]:
    fname_lower = filename.lower()
    is_tool_filename = "tool" in fname_lower or "mcp" in fname_lower
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        items = [item for item in data["tools"] if isinstance(item, dict)]
        if not items:
            return []
        if is_tool_filename or any(_looks_like_mcp_tool_dict(item) for item in items):
            return items
        return []
    if isinstance(data, list) and data:
        if all(_looks_like_mcp_tool_dict(item) for item in data) or (
            is_tool_filename and all(isinstance(item, dict) and "name" in item for item in data)
        ):
            return data
    return []


def _is_placeholder_secret(val: str) -> bool:
    stripped = val.strip()
    if not stripped:
        return True
    if stripped.startswith(("$", "${", "<")) or stripped.endswith(">"):
        return True
    lower = stripped.lower()
    return any(marker in lower for marker in _PLACEHOLDER_MARKERS)


def _is_hardcoded_secret(env_key: str, env_val: str) -> bool:
    if _is_placeholder_secret(env_val):
        return False
    stripped = env_val.strip()
    if _SECRET_PREFIX_RE.match(stripped):
        return True
    segments = set(re.split(r"[^A-Z0-9]+", env_key.upper()))
    if (segments & _SENSITIVE_ENV_SEGMENTS) and len(stripped) >= 12:
        return True
    return False


def _runner_base_name(command: str) -> str:
    name = Path(command).name.lower()
    for ext in (".cmd", ".exe", ".bat"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _is_hardcoded_header_secret(header_key: str, header_val: str) -> bool:
    stripped = _AUTH_SCHEME_RE.sub("", header_val.strip()).strip()
    if _is_placeholder_secret(stripped):
        return False
    if _SECRET_PREFIX_RE.match(stripped):
        return True
    segments = set(re.split(r"[^A-Z0-9]+", header_key.upper()))
    if (segments & _HEADER_SECRET_SEGMENTS) and len(stripped) >= 12:
        return True
    return False


def _extract_runner_package(command: str, args: list[str]) -> str | None:
    cmd_base = _runner_base_name(command)
    if cmd_base not in ("npx", "uvx"):
        return None
    value_flags = _UVX_VALUE_FLAGS if cmd_base == "uvx" else _NPX_VALUE_FLAGS
    i = 0
    while i < len(args):
        tok = args[i].strip()
        if tok in ("--from", "-p", "--package") and i + 1 < len(args):
            return args[i + 1].strip()
        if tok.startswith(("--from=", "--package=")):
            return tok.split("=", 1)[1].strip()
        if tok == "--":
            return args[i + 1].strip() if i + 1 < len(args) else None
        if tok in value_flags and i + 1 < len(args):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _is_pinned_package(command: str, pkg: str) -> bool:
    cmd_base = _runner_base_name(command)
    if cmd_base == "uvx":
        return any(op in pkg for op in ("==", ">=", "<=", "~=", "@"))
    # npm: @scope/name@version has '@' after index 0; unscoped name@version has '@' > 0
    search_from = 1 if pkg.startswith("@") else 0
    if "@" not in pkg[search_from:]:
        return False
    ver = pkg.rsplit("@", 1)[1]
    return bool(ver and ver.lower() not in ("latest", "next", "canary"))


def _audit_server_entry(
    srv: str,
    cfg: Any,
    rel_path: str,
    findings: list[Finding],
    *,
    detail_scope: str = "",
) -> None:
    key_prefix = f"{detail_scope}:" if detail_scope else ""
    if not isinstance(cfg, dict):
        findings.append(
            Finding(
                rule_id="MCP_CONFIG_INVALID_SERVER",
                severity=Severity.ERROR,
                category="mcp",
                message=f"MCP server entry `{srv}` must be a JSON object.",
                path=rel_path,
                target=srv,
                suggestion=(
                    "Configure `command` (stdio) or `url`/`serverUrl`/`httpUrl` (remote HTTP)."
                ),
                metadata={"detail_key": f"invalid:{key_prefix}{srv}"},
            )
        )
        return

    cmd = cfg.get("command")
    url = next(
        (
            cfg.get(k)
            for k in ("url", "serverUrl", "httpUrl")
            if isinstance(cfg.get(k), str) and str(cfg.get(k)).strip()
        ),
        None,
    )
    args = cfg.get("args")
    env = cfg.get("env")
    has_cmd = isinstance(cmd, str) and bool(cmd.strip())
    has_url = isinstance(url, str) and bool(url.strip())
    bad_args = args is not None and (
        not isinstance(args, list) or not all(isinstance(a, str) for a in args)
    )
    bad_env = env is not None and (
        not isinstance(env, dict)
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
    )
    if (not has_cmd and not has_url) or bad_args or bad_env:
        reasons: list[str] = []
        if not has_cmd and not has_url:
            reasons.append("missing non-empty `command` or `url`")
        if bad_args:
            reasons.append("`args` must be a list of strings")
        if bad_env:
            reasons.append("`env` must be a mapping of string keys to string values")
        findings.append(
            Finding(
                rule_id="MCP_CONFIG_INVALID_SERVER",
                severity=Severity.ERROR,
                category="mcp",
                message=f"MCP server entry `{srv}` is invalid ({'; '.join(reasons)}).",
                path=rel_path,
                target=srv,
                suggestion="Fix `command`/`url`, `args`, and `env` types in MCP server config.",
                metadata={"detail_key": f"invalid:{key_prefix}{srv}"},
            )
        )

    if isinstance(env, dict):
        for env_key, env_val in sorted(env.items()):
            if (
                isinstance(env_key, str)
                and isinstance(env_val, str)
                and _is_hardcoded_secret(env_key, env_val)
            ):
                findings.append(
                    Finding(
                        rule_id="MCP_CONFIG_HARDCODED_SECRET",
                        severity=Severity.ERROR,
                        category="security",
                        message=(
                            f"MCP server `{srv}` appears to hardcode a plaintext secret "
                            f"in env var `{env_key}`."
                        ),
                        path=rel_path,
                        target=srv,
                        suggestion=(
                            f"Replace the literal value with `${{{env_key}}}` or load "
                            "it from your secret manager."
                        ),
                        metadata={"detail_key": f"secret:{key_prefix}{srv}:{env_key}"},
                    )
                )

    for headers_field in ("headers", "http_headers"):
        headers_map = cfg.get(headers_field)
        if not isinstance(headers_map, dict):
            continue
        for h_key, h_val in sorted(headers_map.items()):
            if (
                isinstance(h_key, str)
                and isinstance(h_val, str)
                and _is_hardcoded_header_secret(h_key, h_val)
            ):
                findings.append(
                    Finding(
                        rule_id="MCP_CONFIG_HARDCODED_SECRET",
                        severity=Severity.ERROR,
                        category="security",
                        message=(
                            f"MCP server `{srv}` appears to hardcode a plaintext secret "
                            f"in `{headers_field}.{h_key}`."
                        ),
                        path=rel_path,
                        target=srv,
                        suggestion=(
                            "Replace the literal header value with an environment variable "
                            "reference or load it from your secret manager."
                        ),
                        metadata={"detail_key": f"secret:{key_prefix}{srv}:header:{h_key}"},
                    )
                )

    is_sse_type = str(cfg.get("type", "")).lower() == "sse"
    is_sse_url = False
    if has_url:
        parsed_url_path = urllib.parse.urlparse(str(url)).path
        is_sse_url = parsed_url_path.rstrip("/").lower().endswith("/sse")
    if is_sse_type or is_sse_url:
        findings.append(
            Finding(
                rule_id="MCP_CONFIG_DEPRECATED_SSE_URL",
                severity=Severity.WARNING,
                category="mcp",
                message=(
                    f"MCP server `{srv}` uses deprecated HTTP+SSE configuration; "
                    "prefer Streamable HTTP."
                ),
                path=rel_path,
                target=srv,
                suggestion="Migrate endpoint configuration to Streamable HTTP (`/mcp`).",
                metadata={"detail_key": f"sse:{key_prefix}{srv}"},
            )
        )

    if has_cmd and isinstance(args, list) and all(isinstance(a, str) for a in args):
        pkg = _extract_runner_package(str(cmd), args)
        if pkg and not _is_pinned_package(str(cmd), pkg):
            findings.append(
                Finding(
                    rule_id="MCP_CONFIG_UNPINNED_NPX",
                    severity=Severity.INFO,
                    category="security",
                    message=(
                        f"MCP server `{srv}` invokes `{Path(str(cmd)).name}` with "
                        f"unpinned package `{pkg}`."
                    ),
                    path=rel_path,
                    target=srv,
                    suggestion=(
                        "Pin an explicit version (e.g. `@scope/pkg@1.2.3` or `pkg==1.2.3`)."
                    ),
                    metadata={"detail_key": f"unpinned:{key_prefix}{srv}:{pkg}"},
                )
            )


def _looks_like_server_mapping(servers: dict[str, Any]) -> bool:
    if not servers:
        return False
    for val in servers.values():
        if isinstance(val, dict) and any(
            k in val for k in ("command", "url", "serverUrl", "httpUrl")
        ):
            return True
    return False


def _audit_mcp_servers_config(data: dict[str, Any], rel_path: str, findings: list[Finding]) -> int:
    """Audit MCP client configs (`mcpServers`, VS Code `servers`, Claude `projects.*.mcpServers`).

    Returns the number of config blocks audited.
    """
    audited_blocks = 0

    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        audited_blocks += 1
        for server_name, cfg in sorted(servers.items(), key=lambda kv: str(kv[0])):
            _audit_server_entry(str(server_name), cfg, rel_path, findings)

    vscode_servers = data.get("servers")
    norm_rel = rel_path.replace("\\", "/").lower()
    is_vscode_path = norm_rel.endswith((".vscode/mcp.json", "mcp.json", "mcp_config.json"))
    if isinstance(vscode_servers, dict) and (
        is_vscode_path or _looks_like_server_mapping(vscode_servers)
    ):
        audited_blocks += 1
        for server_name, cfg in sorted(vscode_servers.items(), key=lambda kv: str(kv[0])):
            _audit_server_entry(
                str(server_name),
                cfg,
                rel_path,
                findings,
                detail_scope="servers",
            )

    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_cfg in sorted(projects.items(), key=lambda kv: str(kv[0])):
            if not isinstance(proj_cfg, dict):
                continue
            proj_servers = proj_cfg.get("mcpServers")
            if not isinstance(proj_servers, dict):
                continue
            audited_blocks += 1
            proj_hash = hashlib.sha256(
                str(proj_path).encode("utf-8", errors="replace")
            ).hexdigest()[:8]
            for server_name, cfg in sorted(proj_servers.items(), key=lambda kv: str(kv[0])):
                _audit_server_entry(
                    str(server_name),
                    cfg,
                    rel_path,
                    findings,
                    detail_scope=f"proj:{proj_hash}",
                )

    return audited_blocks


def audit_toml_mcp_config(toml_path: Path, rel_path: str) -> tuple[list[Finding], int]:
    """Audit a Codex-style TOML MCP config file (`[mcp_servers.<name>]`)."""
    findings: list[Finding] = []
    try:
        if toml_path.stat().st_size > MAX_SOURCE_BYTES:
            return findings, 0
        raw_bytes = toml_path.read_bytes()
    except OSError:
        return findings, 0
    try:
        data = tomllib.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return findings, 0

    servers = data.get("mcp_servers")
    if not isinstance(servers, dict):
        return findings, 0
    for server_name, cfg in sorted(servers.items(), key=lambda kv: str(kv[0])):
        _audit_server_entry(str(server_name), cfg, rel_path, findings)
    return findings, 1


def _is_jsonc_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    return name_lower in _JSONC_CONFIG_NAMES or "mcp" in name_lower or "claude" in name_lower


class JsonConfigMCPScanner:
    """Scanner for JSON/JSONC MCP tool manifests, client configs, and server.json."""

    name = "json-config"

    def scan(
        self,
        target: Path,
        *,
        ignore_paths: list[str] | None = None,
    ) -> ScanResult:
        tools: list[ToolSpec] = []
        findings: list[Finding] = []
        configs_scanned = 0

        for json_path in iter_source_files(target, ".json"):
            rel_path = display_path(json_path, target)
            if target.is_dir() and (
                is_test_relative_path(rel_path, TEST_FIXTURE_DIRS)
                or json_path.name.startswith("test_")
                or json_path.name.endswith((".test.json", ".snapshot.json"))
            ):
                continue
            if path_is_ignored(rel_path, ignore_paths):
                continue
            raw, read_err = read_text_safe(json_path)
            if read_err is not None:
                if read_err.startswith("encoding:"):
                    findings.append(
                        Finding(
                            rule_id="MCP_ENCODING",
                            severity=Severity.ERROR,
                            category="mcp",
                            message=f"JSON file is not valid UTF-8: {read_err[10:]}",
                            path=rel_path,
                        )
                    )
                continue
            assert raw is not None
            is_mcp_json_name = (
                "tool" in json_path.name.lower()
                or "mcp" in json_path.name.lower()
                or json_path.name.lower() == "server.json"
            )
            try:
                data = json.loads(raw, parse_constant=_reject_non_finite_json)
            except _NonStandardJsonConstantError as exc:
                if is_mcp_json_name:
                    findings.append(
                        Finding(
                            rule_id="MCP_INVALID_JSON",
                            severity=Severity.ERROR,
                            category="mcp",
                            message=f"Failed to parse MCP JSON file ({exc}).",
                            path=rel_path,
                        )
                    )
                continue
            except json.JSONDecodeError:
                parsed_jsonc = None
                non_finite_err: _NonStandardJsonConstantError | None = None
                if _is_jsonc_candidate(json_path):
                    try:
                        parsed_jsonc = json.loads(
                            _strip_jsonc(raw),
                            parse_constant=_reject_non_finite_json,
                        )
                    except _NonStandardJsonConstantError as exc:
                        non_finite_err = exc
                        parsed_jsonc = None
                    except json.JSONDecodeError:
                        parsed_jsonc = None
                if parsed_jsonc is not None:
                    data = parsed_jsonc
                else:
                    if is_mcp_json_name:
                        msg = (
                            f"Failed to parse MCP JSON file ({non_finite_err})."
                            if non_finite_err is not None
                            else "Failed to parse MCP JSON file."
                        )
                        findings.append(
                            Finding(
                                rule_id="MCP_INVALID_JSON",
                                severity=Severity.ERROR,
                                category="mcp",
                                message=msg,
                                path=rel_path,
                            )
                        )
                    continue

            if "\\u" in raw:
                data = _sanitize_json_surrogates(data)

            if isinstance(data, dict):
                audited_blocks = _audit_mcp_servers_config(data, rel_path, findings)
                if audited_blocks > 0:
                    configs_scanned += 1

            if json_path.name == "server.json" and isinstance(data, dict):
                configs_scanned += 1
                srv_name = data.get("name")
                srv_ver = data.get("version")
                if not isinstance(srv_name, str) or not REVERSE_DNS_SERVER_RE.match(
                    srv_name.strip()
                ):
                    findings.append(
                        Finding(
                            rule_id="MCP_INVALID_SERVER_MANIFEST",
                            severity=Severity.WARNING,
                            category="mcp",
                            message=(
                                "MCP Registry manifest `server.json` should declare a reverse-DNS "
                                "`name` (e.g. `io.github.org/server-name`)."
                            ),
                            path=rel_path,
                        )
                    )
                raw_pkgs = data.get("packages")
                pkgs = raw_pkgs if isinstance(raw_pkgs, list) else []
                pkg_versions = [
                    pkg.get("version")
                    for pkg in pkgs
                    if isinstance(pkg, dict)
                    and isinstance(pkg.get("version"), str)
                    and pkg.get("version").strip()
                ]
                has_version = (isinstance(srv_ver, str) and bool(srv_ver.strip())) or bool(
                    pkg_versions
                )
                if not has_version:
                    findings.append(
                        Finding(
                            rule_id="MCP_INVALID_SERVER_MANIFEST",
                            severity=Severity.INFO,
                            category="mcp",
                            message=(
                                "MCP Registry manifest `server.json` omits `version` "
                                "(expected top-level or inside `packages[]`)."
                            ),
                            path=rel_path,
                        )
                    )

            for raw_tool in _extract_json_tools(data, json_path.name):
                name = raw_tool.get("name")
                title = raw_tool.get("title")
                desc = raw_tool.get("description")
                schema = raw_tool.get("inputSchema", raw_tool.get("input_schema"))
                annotations = raw_tool.get("annotations")
                has_output_schema = "outputSchema" in raw_tool or "output_schema" in raw_tool
                output_schema = raw_tool.get("outputSchema", raw_tool.get("output_schema"))
                if has_output_schema and output_schema is None:
                    findings.append(
                        Finding(
                            rule_id="MCP_INVALID_OUTPUT_SCHEMA",
                            severity=Severity.ERROR,
                            category="mcp",
                            message=(
                                f"Tool `{name}` declares `outputSchema: null` "
                                "(omit it when unused per MCP 2026-07-28)."
                            ),
                            path=rel_path,
                            target=name.strip() if isinstance(name, str) else None,
                        )
                    )
                tools.append(
                    ToolSpec(
                        name=name.strip() if isinstance(name, str) else "",
                        description=desc.strip() if isinstance(desc, str) else "",
                        input_schema=schema if isinstance(schema, dict) else None,
                        path=rel_path,
                        source="json",
                        annotations=annotations if isinstance(annotations, dict) else {},
                        title=title.strip() if isinstance(title, str) else None,
                        output_schema=output_schema if has_output_schema else None,
                    )
                )

        return ScanResult(tools=tools, findings=findings, configs_scanned=configs_scanned)


class TomlConfigMCPScanner:
    """Scanner for Codex-style TOML MCP config files (`config.toml`)."""

    name = "toml-config"

    def scan(
        self,
        target: Path,
        *,
        ignore_paths: list[str] | None = None,
    ) -> ScanResult:
        findings: list[Finding] = []
        configs_scanned = 0
        for toml_path in iter_source_files(target, ".toml"):
            if not target.is_file() and toml_path.name.lower() != "config.toml":
                continue
            rel_path = display_path(toml_path, target)
            if target.is_dir() and is_test_relative_path(rel_path, TEST_FIXTURE_DIRS):
                continue
            if path_is_ignored(rel_path, ignore_paths):
                continue
            toml_findings, toml_configs = audit_toml_mcp_config(toml_path, rel_path)
            findings.extend(toml_findings)
            configs_scanned += toml_configs
        return ScanResult(findings=findings, configs_scanned=configs_scanned)
