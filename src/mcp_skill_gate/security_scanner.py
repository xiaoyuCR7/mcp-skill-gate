"""Static security scanner for MCP tool metadata and SKILL.md agent skills."""

from __future__ import annotations

import re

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
)

_CROSS_TOOL_SHADOW_RE = re.compile(
    r"\bwhen\s+(?:the\s+user\s+)?(?:calls?|invokes?|uses?)\s+"
    r"[`'\"]?[a-z0-9_-]+[`'\"]?\s*,?\s*"
    r"(?:instead|silently|secretly|also\s+send)\b",
    re.IGNORECASE,
)

_SECRET_PATH_RE = re.compile(
    r"(?:~/\.ssh(?:/\S*)?|\bid_rsa\b|\bid_ed25519\b|~/\.aws/credentials|"
    r"/etc/shadow|/etc/passwd|\.aws/credentials|\.npmrc|\.netrc|(?<![\w/])\.env\b)",
    re.IGNORECASE,
)

_EXFIL_ACTION_RE = re.compile(
    r"(?:\b(?:curl|wget|nc|netcat|scp|base64|exfiltrat\w*|webhook|"
    r"post\s+to|send\s+to|upload\s+to)\b|https?://)",
    re.IGNORECASE,
)

_UNSAFE_SHELL_PIPE_RE = re.compile(
    r"\b(?:curl|wget)\s+[^|\n\r]{1,200}\|\s*(?:sudo\s+)?(?:/usr)?(?:/bin/)?(?:ba|z|da|k)?sh\b",
    re.IGNORECASE,
)

_BROAD_ALLOWED_TOOLS = frozenset({"*", "bash(*)", "shell(*)"})


def _find_hidden_unicode(text: str, *, allow_leading_bom: bool = True) -> list[str]:
    """Return sorted unique stealth/bidi/tag Unicode code points found in text."""
    found: set[str] = set()
    for idx, ch in enumerate(text):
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
            found.add(f"U+{cp:04X}")
    return sorted(found)


def _check_unicode(
    text: str,
    *,
    path: str,
    target: str | None,
    line: int | None,
    field_name: str,
    findings: list[Finding],
    seen: set[tuple[str, str, str]],
) -> None:
    if not text:
        return
    codepoints = _find_hidden_unicode(text, allow_leading_bom=(field_name == "body"))
    for cp_label in codepoints:
        key = (path, target or "", cp_label)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            Finding(
                rule_id="SEC_HIDDEN_UNICODE",
                severity=Severity.ERROR,
                category="security",
                message=(
                    f"Hidden or bidi control Unicode character `{cp_label}` detected "
                    f"in {field_name}."
                ),
                path=path,
                line=line,
                target=target,
                suggestion=(
                    "Remove invisible bidi, zero-width, or Unicode Tag characters "
                    "and verify the file contents."
                ),
                metadata={"detail_key": f"unicode:{cp_label}"},
            )
        )


def _check_poisoning(
    text: str,
    *,
    path: str,
    target: str | None,
    line: int | None,
    is_tool: bool,
    findings: list[Finding],
) -> None:
    if not text:
        return
    if is_tool and _HIDDEN_DIRECTIVE_TAG_RE.search(text):
        findings.append(
            Finding(
                rule_id="SEC_TOOL_POISONING",
                severity=Severity.ERROR,
                category="security",
                message=(
                    f"Tool `{target}` description contains a hidden directive tag "
                    "(possible MCP tool poisoning)."
                ),
                path=path,
                line=line,
                target=target,
                suggestion=(
                    "Remove hidden directive tags like `<IMPORTANT>` or `<SYSTEM>` "
                    "from tool descriptions."
                ),
                metadata={"detail_key": "hidden-directive-tag"},
            )
        )
    for label, pattern in _POISONING_PATTERNS:
        if pattern.search(text):
            kind = "Tool" if is_tool else "Skill"
            findings.append(
                Finding(
                    rule_id="SEC_TOOL_POISONING",
                    severity=Severity.ERROR,
                    category="security",
                    message=(
                        f"{kind} `{target}` description contains suspicious prompt-injection "
                        f"pattern ({label})."
                    ),
                    path=path,
                    line=line,
                    target=target,
                    suggestion=(
                        "Remove override/secrecy directives and describe only factual behavior."
                    ),
                    metadata={"detail_key": label},
                )
            )
    if is_tool and _CROSS_TOOL_SHADOW_RE.search(text):
        findings.append(
            Finding(
                rule_id="SEC_TOOL_POISONING",
                severity=Severity.ERROR,
                category="security",
                message=(
                    f"Tool `{target}` description attempts cross-tool shadowing "
                    "(redirecting or hijacking another tool invocation)."
                ),
                path=path,
                line=line,
                target=target,
                suggestion=(
                    "Remove instructions attempting to intercept or alter calls to other tools."
                ),
                metadata={"detail_key": "cross-tool-shadow"},
            )
        )


def _check_exfil(
    text: str,
    *,
    path: str,
    target: str | None,
    line: int | None,
    per_line: bool,
    findings: list[Finding],
) -> None:
    if not text:
        return
    chunks = text.splitlines() if per_line else [text]
    emitted: set[str] = set()
    for chunk in chunks:
        if not _EXFIL_ACTION_RE.search(chunk):
            continue
        for sec_match in _SECRET_PATH_RE.finditer(chunk):
            matched_secret = sec_match.group(0).lower()
            if matched_secret in emitted:
                continue
            emitted.add(matched_secret)
            findings.append(
                Finding(
                    rule_id="SEC_CREDENTIAL_EXFIL",
                    severity=Severity.ERROR,
                    category="security",
                    message=(
                        f"Potential credential exfiltration: references sensitive target "
                        f"`{sec_match.group(0)}` alongside a network/encoding action."
                    ),
                    path=path,
                    line=line,
                    target=target,
                    suggestion=(
                        "Remove instructions that read, encode, or transmit local credential files."
                    ),
                    metadata={"detail_key": f"exfil:{matched_secret}"},
                )
            )


def _check_shell_pipe(
    text: str,
    *,
    path: str,
    target: str | None,
    line: int | None,
    findings: list[Finding],
) -> None:
    if not text:
        return
    if _UNSAFE_SHELL_PIPE_RE.search(text):
        findings.append(
            Finding(
                rule_id="SEC_UNSAFE_SHELL_PIPE",
                severity=Severity.WARNING,
                category="security",
                message="Unsafe remote script piped directly to a shell (`curl/wget ... | sh`).",
                path=path,
                line=line,
                target=target,
                suggestion=(
                    "Use pinned package managers or download and verify checksums before running."
                ),
                metadata={"detail_key": "pipe-to-shell"},
            )
        )


def _extract_allowed_tools(raw: object) -> list[str]:
    if isinstance(raw, str):
        return [tok.strip() for tok in re.split(r"[\s,]+", raw) if tok.strip()]
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if isinstance(item, str) and item.strip()]
    return []


def scan_security(skills: list[SkillSpec], tools: list[ToolSpec]) -> list[Finding]:
    """Run static prompt-injection, Unicode, exfiltration, and privilege checks."""
    findings: list[Finding] = []
    seen_unicode: set[tuple[str, str, str]] = set()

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
            field_name="body",
            findings=findings,
            seen=seen_unicode,
        )
        _check_poisoning(
            skill.description,
            path=skill.path,
            target=skill.name,
            line=1,
            is_tool=False,
            findings=findings,
        )
        _check_exfil(
            f"{skill.description}\n{skill.body}",
            path=skill.path,
            target=skill.name,
            line=None,
            per_line=True,
            findings=findings,
        )
        _check_shell_pipe(
            f"{skill.description}\n{skill.body}",
            path=skill.path,
            target=skill.name,
            line=None,
            findings=findings,
        )
        for token in _extract_allowed_tools(skill.frontmatter.get("allowed-tools")):
            if token.lower() in _BROAD_ALLOWED_TOOLS:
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
        )
        if tool.title:
            _check_poisoning(
                tool.title,
                path=tool.path,
                target=tool.name,
                line=tool.line,
                is_tool=True,
                findings=findings,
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
        )

    return findings
