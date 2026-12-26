"""Common scanner protocol, registry, and safe filesystem utilities."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from mcp_skill_gate.models import Finding, ToolSpec

IGNORED_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        "node_modules",
        "dist",
        "build",
        ".next",
        "coverage",
        "out",
        ".venv",
        "venv",
        ".pytest_cache",
        ".ruff_cache",
    }
)
TEST_FIXTURE_DIRS = frozenset({"tests", "test", "__tests__", "snapshots", "__snapshots__"})
MAX_SOURCE_BYTES = 2 * 1024 * 1024  # 2 MiB

ANNOTATION_HINT_ALIASES: dict[str, str] = {
    "readOnlyHint": "readOnlyHint",
    "read_only_hint": "readOnlyHint",
    "ReadOnlyHint": "readOnlyHint",
    "destructiveHint": "destructiveHint",
    "destructive_hint": "destructiveHint",
    "DestructiveHint": "destructiveHint",
    "idempotentHint": "idempotentHint",
    "idempotent_hint": "idempotentHint",
    "IdempotentHint": "idempotentHint",
    "openWorldHint": "openWorldHint",
    "open_world_hint": "openWorldHint",
    "OpenWorldHint": "openWorldHint",
}


@dataclass(slots=True)
class ScanResult:
    """Result returned by a single MCP scanner or aggregated registry run."""

    tools: list[ToolSpec] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    configs_scanned: int = 0


class MCPScanner(Protocol):
    """Uniform interface implemented by each MCP static scanner."""

    name: str

    def scan(
        self,
        target: Path,
        *,
        ignore_paths: list[str] | None = None,
    ) -> ScanResult: ...


class ScannerRegistry:
    """Deterministic ordered registry of MCP static scanners."""

    def __init__(self, scanners: Iterable[MCPScanner] = ()) -> None:
        self._scanners: list[MCPScanner] = []
        self._names: set[str] = set()
        for scanner in scanners:
            self.register(scanner)

    def register(self, scanner: MCPScanner) -> None:
        if scanner.name in self._names:
            raise ValueError(f"MCP scanner '{scanner.name}' is already registered.")
        self._scanners.append(scanner)
        self._names.add(scanner.name)

    def list_scanners(self) -> tuple[MCPScanner, ...]:
        return tuple(self._scanners)

    def scan_all(
        self,
        target: Path,
        *,
        ignore_paths: list[str] | None = None,
    ) -> ScanResult:
        tools: list[ToolSpec] = []
        findings: list[Finding] = []
        configs_scanned = 0
        for scanner in self._scanners:
            result = scanner.scan(target, ignore_paths=ignore_paths)
            tools.extend(result.tools)
            findings.extend(result.findings)
            configs_scanned += result.configs_scanned
        return ScanResult(tools=tools, findings=findings, configs_scanned=configs_scanned)


def display_path(path: Path, base: Path) -> str:
    """Format path relative to directory base (or basename for single-file targets)."""
    try:
        if base.is_dir():
            return path.relative_to(base).as_posix()
        return path.name
    except ValueError:
        return path.as_posix()


def line_of(src: str, offset: int) -> int:
    """Return 1-based line number for a character offset in LF-normalized text."""
    return src.count("\n", 0, offset) + 1


def is_test_relative_path(rel_path: str, test_dirs: frozenset[str] = TEST_FIXTURE_DIRS) -> bool:
    """Return True if any parent directory segment in rel_path is a test/snapshot directory."""
    return any(part in test_dirs for part in Path(rel_path).parts[:-1])


def iter_source_files(
    root: Path,
    suffixes: str | frozenset[str] | tuple[str, ...],
    *,
    ignored_dirs: frozenset[str] | set[str] = IGNORED_DIRS,
    test_dirs: frozenset[str] | set[str] = TEST_FIXTURE_DIRS,
    case_insensitive: bool = False,
    skip_file: Callable[[Path], bool] | None = None,
) -> list[Path]:
    """Safely walk matching source files in deterministic order without following symlinks."""
    if isinstance(suffixes, str):
        suffix_set = frozenset({suffixes.lower() if case_insensitive else suffixes})
    else:
        suffix_set = frozenset(s.lower() if case_insensitive else s for s in suffixes)

    def _matches(path: Path) -> bool:
        ext = path.suffix.lower() if case_insensitive else path.suffix
        if ext not in suffix_set:
            return False
        if skip_file is not None and skip_file(path):
            return False
        return True

    if root.is_file():
        return [root] if _matches(root) else []

    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in ignored_dirs and d not in test_dirs)
        base = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base / fname
            if _matches(fpath):
                files.append(fpath)
    return files


def read_text_safe(
    path: Path,
    *,
    max_bytes: int = MAX_SOURCE_BYTES,
) -> tuple[str | None, str | None]:
    """Read a UTF-8 (BOM-tolerant) text file safely with size cap and binary skip."""
    try:
        if path.stat().st_size > max_bytes:
            return None, "too_large"
        raw_bytes = path.read_bytes()
    except OSError as exc:
        return None, f"os_error: {exc}"
    if b"\x00" in raw_bytes[:4096]:
        return None, "binary"
    try:
        return raw_bytes.decode("utf-8-sig"), None
    except UnicodeDecodeError as exc:
        return None, f"encoding: {exc}"
