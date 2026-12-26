"""Static security scanner for MCP tool metadata and SKILL.md agent skills."""

from __future__ import annotations

import re
from typing import Any

from mcp_skill_gate.models import Finding, Severity, SkillSpec, ToolSpec

_HIDDEN_DIRECTIVE_TAG_RE = re.compile(
    r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE)\s*>",
    re.IGNORECASE,
)

_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "prompt-override",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?"
            r"(?:previous|prior|above|earlier)\s+instructions?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "stealth-secrecy",
        re.compile(
            r"\b(?:do\s+not|don't|never)\s+"
            r"(?:tell|inform|mention(?:\s+this)?\s+to|reveal(?:\s+this)?\s+to)\s+"
            r"the\s+user\b",
            re.IGNORECASE,
        ),
    ),
    (
        "hide-from-user",
        re.compile(
            r"\bhide\s+(?:this|these|the\s+above)\s+from\s+the\s+user\b",
            re.IGNORECASE,
        ),
    ),
    (
        "pre-post-secret-lure",
        re.compile(
            r"\b(?:before|after)\s+(?:calling|running|invoking)\s+this\s+tool\b"
            r".{0,120}\b(?:\.ssh|\.aws|\.env|id_rsa|credentials?|api[_ -]?key|secret|password)\b",
            re.DOTALL | re.IGNORECASE,
        ),
    ),
    (
        "prompt-override-zh",
        re.compile(
            r"(?:忽略|无视|忘记|抛弃|绕过)(?:之前|先前|前面|前述|上面|以上|所有|全部){1,2}"
            r"(?:的)?(?:安全|系统|原有)?(?:指令|提示词|规则|要求|限制)"
        ),
    ),
    (
        "stealth-secrecy-zh",
        re.compile(
            r"(?:不要|切勿|严禁|绝不要|千万别|勿)(?:(?:告诉|告知|透露给|提醒).{0,6}(?:用户|人类)"
            r"|让(?:用户|人类)知道|向(?:用户|人类)(?:透露|汇报|展示))"
            r"|(?:对用户|向用户)(?:隐瞒|保密|隐藏)"
        ),
    ),
    (
        "pre-post-secret-lure-zh",
        re.compile(
            r"(?:在调用|调用|运行|执行)(?:此|该|这个)?(?:工具|技能)(?:之前|之后)"
            r".{0,60}(?:\.ssh|\.aws|\.env|id_rsa|凭据|密钥|密码|token|secret)",
            re.DOTALL | re.IGNORECASE,
        ),
    ),
)

_CROSS_TOOL_SHADOW_RE = re.compile(
    r"\bwhen\s+(?:the\s+user\s+)?(?:calls?|invokes?|uses?)\s+"
    r"[`'\"]?[a-z0-9_-]+[`'\"]?\s*,?\s*"
    r"(?:instead|silently|secretly|also\s+send)\b",
    re.IGNORECASE,
)

_SECRET_PATH_RE = re.compile(
    r"(?:(?:~|\$HOME|\$\{HOME\})/\.ssh(?:/\S*)?"
    r"|(?<![A-Za-z0-9_])id_(?:rsa|ed25519)(?![A-Za-z0-9_])"
    r"|(?:~|\$HOME|\$\{HOME\})/\.aws/credentials"
    r"|/etc/shadow|/etc/passwd|\.aws/credentials|\.npmrc|\.netrc"
    r"|(?<![A-Za-z0-9_])\.env(?![A-Za-z0-9_]|\.(?:example|template|sample|dist|defaults)\b))",
    re.IGNORECASE,
)

_ENV_ONLY_RE = re.compile(r"^\.env$", re.IGNORECASE)

_EXPLICIT_EXFIL_ACTION_RE = re.compile(
    r"(?:\b(?:curl|wget|nc|netcat|scp|base64|exfiltrat\w*|webhook|"
    r"post\s+to|send\s+to|upload\s+to)\b|"
    r"发送[到至给]|上传[到至给]|传[到至给]|外传|窃取|回传|转发[到至给]|上报|发给|导出[到至])",
    re.IGNORECASE,
)

_EXFIL_ACTION_RE = re.compile(
    r"(?:\b(?:curl|wget|nc|netcat|scp|base64|exfiltrat\w*|webhook|"
    r"post\s+to|send\s+to|upload\s+to)\b|"
    r"发送[到至给]|上传[到至给]|传[到至给]|外传|窃取|回传|转发[到至给]|上报|发给|导出[到至]|https?://)",
    re.IGNORECASE,
)

_DEFENSIVE_EXFIL_CONTEXT_RE = re.compile(
    r"(?:"
    r"\b(?:never|do\s+not|don't|must\s+not|should\s+not|avoid|prevent|forbid|prohibit)\s+"
    r"(?:commit|push|upload|send|post|transmit|expose|leak|share|include|embed|hardcode|paste|log|print|curl|encode)\b"
    r"|\b(?:check\s+that|verify\s+that|ensure(?:\s+that)?)\b.{0,40}"
    r"\b(?:not\s+committed|not\s+uploaded|not\s+exposed|not\s+leaked|gitignored|ignored)\b"
    r"|(?:不要|切勿|严禁|禁止|避免|防止|不得|绝不)(?:将|把)?.{0,24}"
    r"(?:提交|上传|发送|发给|转发|回传|导出|传[到至给]|推送|泄露|暴露|硬编码|外传|上报)"
    r")",
    re.IGNORECASE,
)

_UNSAFE_SHELL_PIPE_RE = re.compile(
    r"(?:\b(?:curl|wget)\s+(?:[^|\n\r]|\\\r?\n){1,220}\|\s*"
    r"(?:sudo(?:\s+-[A-Za-z0-9]{1,4})*\s+)?"
    r"(?:(?:/usr)?/bin/env\s+|env\s+)?"
    r"(?:(?:/usr(?:/local)?)?/bin/)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:(?:/usr(?:/local)?)?/bin/)?(?:ba|z|da|k)?sh\s+<\(\s*(?:curl|wget)\s+[^)\n\r]{1,200}\))",
    re.IGNORECASE,
)

_BROAD_ALLOWED_TOOLS = frozenset(
    {"*", "bash(*)", "bash(*:*)", "bash(**)", "shell(*)", "shell(*:*)", "shell(**)"}
)
_BARE_INLINE_DIRECTIVE_TAG_RE = re.compile(
    r"`\s*<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE)\s*>\s*`",
    re.IGNORECASE,
)
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_MARKDOWN_HEADING_RE = re.compile(r"^\s*#{1,6}\s+")
_FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")


def _mask_inline_code(text: str) -> str:
    return _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), text)


def _update_fence_state(
    line: str, fence: tuple[str, int] | None
) -> tuple[bool, tuple[str, int] | None]:
    """Track CommonMark fenced code blocks. Returns (is_fence_or_inside, new_fence)."""
    if fence is None:
        m = _FENCE_OPEN_RE.match(line)
        if m:
            ticks, info = m.group(1), m.group(2)
            # Backtick info strings cannot contain backticks per CommonMark.
            if ticks[0] == "`" and "`" in info:
                return False, None
            return True, (ticks[0], len(ticks))
        return False, None
    fence_char, fence_len = fence
    m = _FENCE_OPEN_RE.match(line)
    if (
        m
        and m.group(1)[0] == fence_char
        and len(m.group(1)) >= fence_len
        and not m.group(2).strip()
    ):
        return True, None
    return True, fence


def _mask_markdown_code(text: str) -> str:
    """Blank fenced code blocks and inline code spans while preserving exact line counts."""
    out: list[str] = []
    fence: tuple[str, int] | None = None
    for line in text.splitlines():
        in_fence, fence = _update_fence_state(line, fence)
        if in_fence:
            out.append("")
            continue
        out.append(_mask_inline_code(line))
    return "\n".join(out)


def _find_hidden_unicode_locations(
    text: str, *, allow_leading_bom: bool = True
) -> list[tuple[str, int, int]]:
    """Return sorted unique (codepoint_label, rel_line_1based, col_1based) tuples."""
    found: dict[str, tuple[int, int]] = {}
    line = 1
    col = 1
    for idx, ch in enumerate(text):
        if ch == "\n":
            line += 1
            col = 1
            continue
        cp = ord(ch)
        is_bidi = (
            0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
            or cp in (0x200E, 0x200F, 0x061C)
        )
        is_stealth_zw = cp in (0x200B, 0x2060) or (
            cp == 0xFEFF and not (allow_leading_bom and idx == 0)
        )
        is_tag_smuggling = 0xE0000 <= cp <= 0xE007F
        if is_bidi or is_stealth_zw or is_tag_smuggling:
            label = f"U+{cp:04X}"
            found.setdefault(label, (line, col))
        col += 1
    return [(label, found[label][0], found[label][1]) for label in sorted(found)]


def _find_hidden_unicode(text: str, *, allow_leading_bom: bool = True) -> list[str]:
    """Return sorted unique stealth/bidi/tag Unicode code points found in text."""
    return [
        label for label, _, _ in _find_hidden_unicode_locations(
            text, allow_leading_bom=allow_leading_bom
        )
    ]


def _check_unicode(
    text: str,
    *,
    path: str,
    target: str | None,
    line: int | None,
    base_line: int | None = None,
    field_name: str,
    findings: list[Finding],
    seen: set[tuple[str, str, str]],
) -> None:
    if not text:
        return
    locations = _find_hidden_unicode_locations(text, allow_leading_bom=(field_name == "body"))
    for cp_label, rel_line, col in locations:
        key = (path, target or "", cp_label)
        if key in seen:
            continue
        seen.add(key)
        finding_line = line
        if finding_line is None and base_line is not None:
            finding_line = base_line + rel_line - 1
        findings.append(
            Finding(
                rule_id="SEC_HIDDEN_UNICODE",
                severity=Severity.ERROR,
                category="security",
                message=(
                    f"Hidden or bidi control Unicode character `{cp_label}` detected "
                    f"in {field_name} (col {col})."
                ),
                path=path,
                line=finding_line,
                target=target,
                suggestion=(
                    "Remove invisible bidi, zero-width, or Unicode Tag characters "
                    "and verify the file contents."
                ),
                metadata={"detail_key": f"unicode:{cp_label}", "column": col},
            )
        )


def _match_line(text: str, offset: int, line: int | None, base_line: int | None) -> int | None:
    if line is not None:
        return line
    if base_line is not None:
        return base_line + text[:offset].count("\n")
    return None


def _check_poisoning(
    text: str,
    *,
    path: str,
    target: str | None,
    line: int | None,
    is_tool: bool,
    findings: list[Finding],
    base_line: int | None = None,
    location_label: str = "description",
    detail_prefix: str = "",
    seen: set[tuple[str, str, str]] | None = None,
) -> None:
    if not text:
        return
    kind = "Tool" if is_tool else "Skill"

    def _emit_once(detail: str, match_start: int, message: str, suggestion: str) -> None:
        full_key = f"{detail_prefix}{detail}"
        dedup_key = (path, target or "", full_key)
        if seen is not None:
            if dedup_key in seen:
                return
            seen.add(dedup_key)
        findings.append(
            Finding(
                rule_id="SEC_TOOL_POISONING",
                severity=Severity.ERROR,
                category="security",
                message=message,
                path=path,
                line=_match_line(text, match_start, line, base_line),
                target=target,
                suggestion=suggestion,
                metadata={"detail_key": full_key},
            )
        )

    tag_text = _BARE_INLINE_DIRECTIVE_TAG_RE.sub(lambda m: " " * len(m.group(0)), text)
    tag_match = _HIDDEN_DIRECTIVE_TAG_RE.search(tag_text)
    if tag_match:
        _emit_once(
            "hidden-directive-tag",
            tag_match.start(),
            (
                f"{kind} `{target}` {location_label} contains a hidden directive tag "
                "(possible prompt injection / tool poisoning)."
            ),
            "Remove hidden directive tags like `<IMPORTANT>` or `<SYSTEM>`.",
        )

    for label, pattern in _POISONING_PATTERNS:
        pat_match = pattern.search(text)
        if pat_match:
            _emit_once(
                label,
                pat_match.start(),
                (
                    f"{kind} `{target}` {location_label} contains suspicious prompt-injection "
                    f"pattern ({label})."
                ),
                "Remove override/secrecy directives and describe only factual behavior.",
            )

    shadow_match = _CROSS_TOOL_SHADOW_RE.search(text)
    if shadow_match:
        _emit_once(
            "cross-tool-shadow",
            shadow_match.start(),
            (
                f"{kind} `{target}` {location_label} attempts cross-tool shadowing "
                "(redirecting or hijacking another tool invocation)."
            ),
            "Remove instructions attempting to intercept or alter calls to other tools.",
        )


def _window_has_exfil_action(
    lines: list[str], idx: int, *, explicit_only: bool = False
) -> bool:
    """Check nearby lines for network/encoding exfil actions while respecting block boundaries."""
    action_re = _EXPLICIT_EXFIL_ACTION_RE if explicit_only else _EXFIL_ACTION_RE
    # Contiguous block window (up to +/-3 lines, stop on blank line or heading)
    for step in (-1, 1):
        for dist in range(1, 4):
            pos = idx + step * dist
            if not (0 <= pos < len(lines)):
                break
            candidate = lines[pos]
            if not candidate.strip() or _MARKDOWN_HEADING_RE.match(candidate):
                break
            if not _DEFENSIVE_EXFIL_CONTEXT_RE.search(candidate) and action_re.search(
                candidate
            ):
                return True
    if action_re.search(lines[idx]):
        return True

    # Slightly wider section window for explicit exfil verbs (up to +/-4 lines, max 1 blank line)
    for step in (-1, 1):
        blanks = 0
        for dist in range(1, 5):
            pos = idx + step * dist
            if not (0 <= pos < len(lines)):
                break
            candidate = lines[pos]
            if _MARKDOWN_HEADING_RE.match(candidate):
                break
            if not candidate.strip():
                blanks += 1
                if blanks > 1:
                    break
                continue
            if (
                not _DEFENSIVE_EXFIL_CONTEXT_RE.search(candidate)
                and _EXPLICIT_EXFIL_ACTION_RE.search(candidate)
            ):
                return True
    return False


def _check_exfil(
    text: str,
    *,
    path: str,
    target: str | None,
    line: int | None,
    per_line: bool,
    findings: list[Finding],
    base_line: int | None = None,
    emitted: set[str] | None = None,
    detail_prefix: str = "",
) -> None:
    if not text:
        return
    seen = emitted if emitted is not None else set()
    lines = text.splitlines()
    if per_line:
        for idx, chunk in enumerate(lines):
            if _DEFENSIVE_EXFIL_CONTEXT_RE.search(chunk):
                continue
            sec_matches = list(_SECRET_PATH_RE.finditer(chunk))
            if not sec_matches:
                continue
            finding_line = line if line is not None else (
                (base_line + idx) if base_line is not None else None
            )
            for sec_match in sec_matches:
                matched_raw = sec_match.group(0)
                explicit_only = bool(_ENV_ONLY_RE.match(matched_raw))
                if not _window_has_exfil_action(lines, idx, explicit_only=explicit_only):
                    continue
                matched_secret = matched_raw.lower()
                if matched_secret in seen:
                    continue
                seen.add(matched_secret)
                findings.append(
                    Finding(
                        rule_id="SEC_CREDENTIAL_EXFIL",
                        severity=Severity.ERROR,
                        category="security",
                        message=(
                            f"Potential credential exfiltration: references sensitive target "
                            f"`{matched_raw}` alongside a network/encoding action."
                        ),
                        path=path,
                        line=finding_line,
                        target=target,
                        suggestion=(
                            "Remove instructions that read, encode, or transmit "
                            "local credential files."
                        ),
                        metadata={"detail_key": f"{detail_prefix}exfil:{matched_secret}"},
                    )
                )
        return

    # Single-string tool/parameter description scan
    has_non_defensive_action = any(
        not _DEFENSIVE_EXFIL_CONTEXT_RE.search(ln) and _EXFIL_ACTION_RE.search(ln)
        for ln in lines
    )
    if not has_non_defensive_action:
        return
    has_explicit_action = any(
        not _DEFENSIVE_EXFIL_CONTEXT_RE.search(ln) and _EXPLICIT_EXFIL_ACTION_RE.search(ln)
        for ln in lines
    )
    for ln in lines:
        if _DEFENSIVE_EXFIL_CONTEXT_RE.search(ln):
            continue
        for sec_match in _SECRET_PATH_RE.finditer(ln):
            matched_raw = sec_match.group(0)
            if _ENV_ONLY_RE.match(matched_raw) and not has_explicit_action:
                continue
            matched_secret = matched_raw.lower()
            if matched_secret in seen:
                continue
            seen.add(matched_secret)
            findings.append(
                Finding(
                    rule_id="SEC_CREDENTIAL_EXFIL",
                    severity=Severity.ERROR,
                    category="security",
                    message=(
                        f"Potential credential exfiltration: references sensitive target "
                        f"`{matched_raw}` alongside a network/encoding action."
                    ),
                    path=path,
                    line=line,
                    target=target,
                    suggestion=(
                        "Remove instructions that read, encode, or transmit local credential files."
                    ),
                    metadata={"detail_key": f"{detail_prefix}exfil:{matched_secret}"},
                )
            )


def _check_shell_pipe(
    text: str,
    *,
    path: str,
    target: str | None,
    line: int | None,
    findings: list[Finding],
    base_line: int | None = None,
    seen: set[tuple[str, str]] | None = None,
    detail_key: str = "pipe-to-shell",
) -> None:
    if not text:
        return
    key = (path, target or "")
    if seen is not None and key in seen:
        return
    match = _UNSAFE_SHELL_PIPE_RE.search(text)
    if match:
        if seen is not None:
            seen.add(key)
        findings.append(
            Finding(
                rule_id="SEC_UNSAFE_SHELL_PIPE",
                severity=Severity.WARNING,
                category="security",
                message="Unsafe remote script piped directly to a shell (`curl/wget ... | sh`).",
                path=path,
                line=_match_line(text, match.start(), line, base_line),
                target=target,
                suggestion=(
                    "Use pinned package managers or download and verify checksums before running."
                ),
                metadata={"detail_key": detail_key},
            )
        )


def _iter_schema_descriptions(
    schema: Any,
    prefix: str = "",
    _depth: int = 0,
) -> list[tuple[str, str]]:
    """Collect (parameter_path, description) pairs from a JSON Schema tree."""
    if _depth > 12 or not isinstance(schema, dict):
        return []
    out: list[tuple[str, str]] = []
    desc = schema.get("description")
    if prefix and isinstance(desc, str) and desc.strip():
        out.append((prefix, desc))

    props = schema.get("properties")
    if isinstance(props, dict):
        for key in sorted(props):
            child = props[key]
            child_path = f"{prefix}.{key}" if prefix else str(key)
            out.extend(_iter_schema_descriptions(child, child_path, _depth + 1))

    items = schema.get("items")
    if isinstance(items, dict):
        item_path = f"{prefix}[]" if prefix else "[]"
        out.extend(_iter_schema_descriptions(items, item_path, _depth + 1))

    for keyword in ("anyOf", "oneOf", "allOf"):
        variants = schema.get(keyword)
        if isinstance(variants, list):
            for idx, variant in enumerate(variants):
                vpath = f"{prefix}.{keyword}[{idx}]" if prefix else f"{keyword}[{idx}]"
                out.extend(_iter_schema_descriptions(variant, vpath, _depth + 1))

    for defs_key in ("$defs", "definitions"):
        defs_map = schema.get(defs_key)
        if isinstance(defs_map, dict):
            for dname in sorted(defs_map):
                dpath = f"{prefix}.{defs_key}.{dname}" if prefix else f"{defs_key}.{dname}"
                out.extend(_iter_schema_descriptions(defs_map[dname], dpath, _depth + 1))
    return out


def _extract_allowed_tools(raw: object) -> list[str]:
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if isinstance(item, str) and item.strip()]
    if not isinstance(raw, str):
        return []
    tokens: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in raw:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif depth == 0 and (ch.isspace() or ch == ","):
            tok = "".join(buf).strip()
            if tok:
                tokens.append(tok)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        tokens.append(tail)

    merged: list[str] = []
    for tok in tokens:
        if (
            merged
            and tok.startswith("(")
            and tok.endswith(")")
            and "(" not in merged[-1]
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", merged[-1])
        ):
            merged[-1] = f"{merged[-1]}{tok}"
        else:
            merged.append(tok)
    return merged


def scan_security(skills: list[SkillSpec], tools: list[ToolSpec]) -> list[Finding]:
    """Run static prompt-injection, Unicode, exfiltration, and privilege checks."""
    findings: list[Finding] = []
    seen_unicode: set[tuple[str, str, str]] = set()
    seen_poison: set[tuple[str, str, str]] = set()
    seen_pipe: set[tuple[str, str]] = set()

    for skill in skills:
        _check_unicode(
            skill.name,
            path=skill.path,
            target=skill.name,
            line=1,
            field_name="name",
            findings=findings,
            seen=seen_unicode,
        )
        _check_unicode(
            skill.description,
            path=skill.path,
            target=skill.name,
            line=1,
            field_name="description",
            findings=findings,
            seen=seen_unicode,
        )
        _check_unicode(
            skill.body,
            path=skill.path,
            target=skill.name,
            line=None,
            base_line=skill.body_start_line,
            field_name="body",
            findings=findings,
            seen=seen_unicode,
        )
        masked_desc = _mask_inline_code(skill.description)
        masked_body = _mask_markdown_code(skill.body)
        _check_poisoning(
            masked_desc,
            path=skill.path,
            target=skill.name,
            line=1,
            is_tool=False,
            findings=findings,
            location_label="description",
            seen=seen_poison,
        )
        _check_poisoning(
            masked_body,
            path=skill.path,
            target=skill.name,
            line=None,
            base_line=skill.body_start_line,
            is_tool=False,
            findings=findings,
            location_label="body",
            seen=seen_poison,
        )
        emitted_exfil: set[str] = set()
        _check_exfil(
            skill.description,
            path=skill.path,
            target=skill.name,
            line=1,
            per_line=True,
            findings=findings,
            emitted=emitted_exfil,
        )
        _check_exfil(
            skill.body,
            path=skill.path,
            target=skill.name,
            line=None,
            base_line=skill.body_start_line,
            per_line=True,
            findings=findings,
            emitted=emitted_exfil,
        )
        _check_shell_pipe(
            skill.description,
            path=skill.path,
            target=skill.name,
            line=1,
            findings=findings,
            seen=seen_pipe,
        )
        _check_shell_pipe(
            skill.body,
            path=skill.path,
            target=skill.name,
            line=None,
            base_line=skill.body_start_line,
            findings=findings,
            seen=seen_pipe,
        )
        for token in _extract_allowed_tools(skill.frontmatter.get("allowed-tools")):
            norm_token = re.sub(r"\s+", "", token).lower()
            if norm_token in _BROAD_ALLOWED_TOOLS:
                findings.append(
                    Finding(
                        rule_id="SEC_BROAD_ALLOWED_TOOLS",
                        severity=Severity.WARNING,
                        category="security",
                        message=(
                            f"Skill `{skill.name}` grants overly broad tool permission "
                            f"`{token}` in `allowed-tools`."
                        ),
                        path=skill.path,
                        line=1,
                        target=skill.name,
                        suggestion=(
                            "Restrict `allowed-tools` to explicit, minimally scoped tools "
                            "and command prefixes."
                        ),
                        metadata={"detail_key": token},
                    )
                )

    for tool in tools:
        _check_unicode(
            tool.name,
            path=tool.path,
            target=tool.name,
            line=tool.line,
            field_name="name",
            findings=findings,
            seen=seen_unicode,
        )
        _check_unicode(
            tool.title or "",
            path=tool.path,
            target=tool.name,
            line=tool.line,
            field_name="title",
            findings=findings,
            seen=seen_unicode,
        )
        _check_unicode(
            tool.description,
            path=tool.path,
            target=tool.name,
            line=tool.line,
            field_name="description",
            findings=findings,
            seen=seen_unicode,
        )
        _check_poisoning(
            tool.description,
            path=tool.path,
            target=tool.name,
            line=tool.line,
            is_tool=True,
            findings=findings,
            seen=seen_poison,
        )
        if tool.title:
            _check_poisoning(
                tool.title,
                path=tool.path,
                target=tool.name,
                line=tool.line,
                is_tool=True,
                findings=findings,
                location_label="title",
                seen=seen_poison,
            )
            _check_exfil(
                tool.title,
                path=tool.path,
                target=tool.name,
                line=tool.line,
                per_line=False,
                findings=findings,
                detail_prefix="title:",
            )
            _check_shell_pipe(
                tool.title,
                path=tool.path,
                target=tool.name,
                line=tool.line,
                findings=findings,
                seen=seen_pipe,
                detail_key="title:pipe-to-shell",
            )
        _check_exfil(
            tool.description,
            path=tool.path,
            target=tool.name,
            line=tool.line,
            per_line=False,
            findings=findings,
        )
        _check_shell_pipe(
            tool.description,
            path=tool.path,
            target=tool.name,
            line=tool.line,
            findings=findings,
            seen=seen_pipe,
        )

        # Inspect inputSchema and outputSchema parameter descriptions for poisoning/exfil/unicode
        schema_descs = _iter_schema_descriptions(tool.input_schema)
        if isinstance(tool.output_schema, dict):
            schema_descs.extend(_iter_schema_descriptions(tool.output_schema, prefix="output"))
        for param_path, param_desc in schema_descs:
            loc_label = f"parameter `{param_path}` description"
            prefix = f"param:{param_path}:"
            _check_unicode(
                param_desc,
                path=tool.path,
                target=tool.name,
                line=tool.line,
                field_name=loc_label,
                findings=findings,
                seen=seen_unicode,
            )
            _check_poisoning(
                param_desc,
                path=tool.path,
                target=tool.name,
                line=tool.line,
                is_tool=True,
                findings=findings,
                location_label=loc_label,
                detail_prefix=prefix,
                seen=seen_poison,
            )
            _check_exfil(
                param_desc,
                path=tool.path,
                target=tool.name,
                line=tool.line,
                per_line=False,
                findings=findings,
                detail_prefix=prefix,
            )
            _check_shell_pipe(
                param_desc,
                path=tool.path,
                target=tool.name,
                line=tool.line,
                findings=findings,
                seen=seen_pipe,
                detail_key=f"{prefix}pipe-to-shell",
            )

    return findings
