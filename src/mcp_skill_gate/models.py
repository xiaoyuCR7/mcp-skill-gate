"""Structured data models for Layer 0 static audit findings and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from mcp_skill_gate._version import __version__


class Severity(StrEnum):
    """Severity level for an audit finding."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 1,
            Severity.WARNING: 2,
            Severity.ERROR: 3,
        }[self]


def _effective_confidence(finding: Finding) -> str:
    if finding.confidence:
        return finding.confidence
    from mcp_skill_gate.rules import confidence_for_rule

    return confidence_for_rule(finding.rule_id)


@dataclass(slots=True)
class Finding:
    """Single lint or conflict finding produced by a scanner."""

    rule_id: str
    severity: Severity
    category: str
    message: str
    path: str
    line: int | None = None
    target: str | None = None
    suggestion: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    confidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "confidence": _effective_confidence(self),
            "category": self.category,
            "message": self.message,
            "path": self.path,
        }
        if self.line is not None:
            payload["line"] = self.line
        if self.target is not None:
            payload["target"] = self.target
        if self.suggestion is not None:
            payload["suggestion"] = self.suggestion
        if self.metadata:
            payload["metadata"] = self.metadata
        return payload


@dataclass(slots=True)
class SkillSpec:
    """Parsed metadata and body metrics for a SKILL.md file."""

    name: str
    description: str
    path: str
    body: str
    frontmatter: dict[str, Any] = field(default_factory=dict)
    line_count: int = 0
    char_count: int = 0
    relative_links: list[str] = field(default_factory=list)
    body_start_line: int = 1
    scope: str = "."

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "path": self.path,
            "line_count": self.line_count,
            "char_count": self.char_count,
        }


@dataclass(slots=True)
class ToolSpec:
    """Parsed static metadata for an MCP tool definition."""

    name: str
    description: str
    input_schema: dict[str, Any] | None
    path: str
    line: int | None = None
    source: str = "json"
    annotations: dict[str, Any] = field(default_factory=dict)
    title: str | None = None
    output_schema: Any = None
    scope: str = "."
    version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "path": self.path,
            "line": self.line,
            "source": self.source,
            "has_schema": self.input_schema is not None,
        }
        if self.title is not None:
            payload["title"] = self.title
        if self.input_schema is not None:
            payload["input_schema"] = self.input_schema
        if self.output_schema is not None:
            payload["has_output_schema"] = True
        if self.annotations:
            payload["annotations"] = self.annotations
        if self.scope != ".":
            payload["scope"] = self.scope
        if self.version is not None:
            payload["version"] = self.version
        return payload


@dataclass(slots=True)
class Collision:
    """Detected lexical/semantic routing overlap between two skills or tools."""

    kind: str
    left_name: str
    right_name: str
    left_path: str
    right_path: str
    jaccard: float
    tfidf_cosine: float
    shared_tokens: list[str]
    severity: Severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "left_name": self.left_name,
            "right_name": self.right_name,
            "left_path": self.left_path,
            "right_path": self.right_path,
            "jaccard": round(self.jaccard, 4),
            "tfidf_cosine": round(self.tfidf_cosine, 4),
            "shared_tokens": self.shared_tokens,
            "severity": self.severity.value,
        }


@dataclass(slots=True)
class Report:
    """Aggregated Layer 0 static audit report."""

    target: str
    findings: list[Finding] = field(default_factory=list)
    skills: list[SkillSpec] = field(default_factory=list)
    tools: list[ToolSpec] = field(default_factory=list)
    collisions: list[Collision] = field(default_factory=list)
    duration_ms: float = 0.0
    suppressed_count: int = 0
    token_budget: dict[str, Any] = field(default_factory=dict)
    configs_scanned: int = 0
    default_fail_on_confidence: str = "heuristic"

    @property
    def is_empty_scan(self) -> bool:
        return (
            not self.skills
            and not self.tools
            and self.configs_scanned == 0
            and not self.findings
        )

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.INFO)

    def should_fail(self, fail_on: str = "error", *, min_confidence: str = "heuristic") -> bool:
        mode = fail_on.lower()
        if mode == "none":
            return False
        from mcp_skill_gate.rules import CONFIDENCE_RANK

        min_rank = CONFIDENCE_RANK.get(min_confidence.lower(), 1)
        eligible = [
            item
            for item in self.findings
            if CONFIDENCE_RANK.get(_effective_confidence(item), 2) >= min_rank
        ]
        if mode == "warning":
            return any(item.severity in (Severity.ERROR, Severity.WARNING) for item in eligible)
        return any(item.severity == Severity.ERROR for item in eligible)

    def summary(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "skills_scanned": len(self.skills),
            "tools_scanned": len(self.tools),
            "findings_total": len(self.findings),
            "errors": self.error_count,
            "warnings": self.warning_count,
            "infos": self.info_count,
            "collisions": len(self.collisions),
            "duration_ms": round(self.duration_ms, 2),
        }
        if self.configs_scanned > 0:
            payload["configs_scanned"] = self.configs_scanned
        if self.suppressed_count > 0:
            payload["suppressed"] = self.suppressed_count
        if self.token_budget:
            payload["estimated_catalog_tokens"] = int(
                self.token_budget.get("total_catalog_tokens", 0)
            )
        return payload

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool": "mcp-skill-gate",
            "version": __version__,
            "layer": 0,
            "target": self.target,
            "summary": self.summary(),
            "skills": [skill.to_dict() for skill in self.skills],
            "tools": [tool.to_dict() for tool in self.tools],
            "collisions": [col.to_dict() for col in self.collisions],
            "findings": [finding.to_dict() for finding in self.findings],
        }
        if self.token_budget:
            payload["token_budget"] = self.token_budget
        return payload
