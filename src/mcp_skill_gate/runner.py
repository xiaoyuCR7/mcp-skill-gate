"""Orchestrates Layer 0 static scans and collision detection."""

from __future__ import annotations

import time
from pathlib import Path

from mcp_skill_gate.conflict import detect_collisions
from mcp_skill_gate.mcp_scanner import scan_mcp_tools
from mcp_skill_gate.models import Report
from mcp_skill_gate.skill_scanner import scan_skills


def run_layer0_audit(target: str | Path) -> Report:
    """Run Layer 0 static analysis on a file or directory."""
    start = time.perf_counter()
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"Target path does not exist: {target_path}")

    skills, skill_findings = scan_skills(target_path)
    tools, mcp_findings = scan_mcp_tools(target_path)
    collisions, collision_findings = detect_collisions(skills, tools)

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return Report(
        target=target_path.as_posix(),
        findings=[*skill_findings, *mcp_findings, *collision_findings],
        skills=skills,
        tools=tools,
        collisions=collisions,
        duration_ms=elapsed_ms,
    )
