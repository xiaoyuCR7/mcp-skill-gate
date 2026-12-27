"""Shared formatting helpers for mcp-skill-gate reporters."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from mcp_skill_gate.config import _strip_leading_dot_slash

_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BACKTICK_RUN_RE = re.compile(r"`+")
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?")
_ANSI_STRING_SEQ_RE = re.compile(r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b(?:[ -/]*[0-~])?")
_TERMINAL_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_RESET = "\033[0m"
_BOLD = "\033[1m"
_RED = "\033[31m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"
_GREEN = "\033[32m"
_DIM = "\033[2m"


def _sanitize_utf8(text: str) -> str:
    return _SURROGATE_RE.sub("\ufffd", str(text))


def _sanitize_terminal_text(text: str) -> str:
    cleaned = _sanitize_utf8(text)
    cleaned = _ANSI_OSC_RE.sub("", cleaned)
    cleaned = _ANSI_STRING_SEQ_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_ESC_RE.sub("", cleaned)
    cleaned = cleaned.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return _TERMINAL_CTRL_RE.sub("", cleaned)


def _sanitize_xml(text: str) -> str:
    return _XML_ILLEGAL_RE.sub("", str(text))


def _paint(text: str, code: str, color: bool) -> str:
    return f"{code}{text}{_RESET}" if color else text


def _sort_findings(findings: list[Any]) -> list[Any]:
    return sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.path, f.line or 0, f.rule_id, f.target or "", f.message),
    )


def _escape_md_cell(text: str) -> str:
    return str(text).replace("|", r"\|").replace("\r\n", " ").replace("\n", " ").replace("\r", " ")


def _escape_md_prose(text: str) -> str:
    return _escape_md_cell(text).replace("<", "&lt;").replace(">", "&gt;")


def _md_code_cell(text: str) -> str:
    escaped = _escape_md_cell(text)
    if not escaped:
        return "``"
    runs = [len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(escaped)]
    fence = "`" * (max(runs) + 1 if runs else 1)
    if (
        escaped.startswith("`")
        or escaped.endswith("`")
        or (escaped.startswith(" ") and escaped.endswith(" ") and escaped.strip())
    ):
        return f"{fence} {escaped} {fence}"
    return f"{fence}{escaped}{fence}"


def _sarif_uri(path_str: str) -> str:
    return quote(_strip_leading_dot_slash(_sanitize_utf8(path_str)), safe="/:@-._~")


def _format_cost_delta(deltas: dict[str, Any]) -> str:
    cost = deltas.get("cost_usd")
    if not cost:
        return "n/a"
    pct = cost.get("delta_pct")
    pct_str = f" ({pct:+.1f}%)" if pct is not None else ""
    return f"${cost['baseline']:.6f} -> ${cost['candidate']:.6f} ({cost['delta']:+.6f}{pct_str})"


def _format_finding_loc(item: dict[str, Any]) -> str:
    path = str(item.get("path") or "")
    line = item.get("line")
    return f"{path}:{line}" if line else path


def _clean_demo_label(label: str) -> str:
    if "_demo_data" in label or "site-packages" in label:
        return label.replace("\\", "/").rsplit("/", 1)[-1]
    return label
