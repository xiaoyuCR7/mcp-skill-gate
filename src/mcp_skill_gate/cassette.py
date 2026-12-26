"""Single-file append-only JSONL cassette recorder and deterministic player."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

CassetteMode = Literal["record", "replay", "strict", "update"]


class CassetteError(RuntimeError):
    """Base error for cassette recording or replay failures."""


class CassetteMissingError(CassetteError):
    """Raised when a cassette entry cannot be found for a request."""


class CassetteMismatchError(CassetteError):
    """Raised when a replayed request drifts from the recorded request fingerprint."""


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible value into a canonical deterministic string."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def fingerprint_request(request: dict[str, Any]) -> str:
    """Compute a stable SHA-256 hex digest of a canonicalized request payload."""
    return hashlib.sha256(canonical_json(request).encode("utf-8")).hexdigest()


def diff_mappings(
    expected: dict[str, Any],
    actual: dict[str, Any],
    prefix: str = "",
) -> list[str]:
    """Return human-readable field-level differences between two request mappings."""
    diffs: list[str] = []
    all_keys = sorted(set(expected) | set(actual))
    for key in all_keys:
        path = f"{prefix}.{key}" if prefix else key
        if key not in expected:
            diffs.append(f"+ {path}: unexpected={actual[key]!r}")
        elif key not in actual:
            diffs.append(f"- {path}: missing (expected={expected[key]!r})")
        else:
            exp_val = expected[key]
            act_val = actual[key]
            if isinstance(exp_val, dict) and isinstance(act_val, dict):
                diffs.extend(diff_mappings(exp_val, act_val, prefix=path))
            elif exp_val != act_val:
                diffs.append(f"~ {path}: expected={exp_val!r} got={act_val!r}")
    return diffs


@dataclass(slots=True)
class CassetteEntry:
    """One recorded request/response interaction in a JSONL cassette."""

    case_id: str
    fingerprint: str
    request: dict[str, Any]
    response: dict[str, Any]
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "case_id": self.case_id,
            "fingerprint": self.fingerprint,
            "request": self.request,
            "response": self.response,
        }
        if self.meta:
            payload["meta"] = self.meta
        return payload

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CassetteEntry:
        if not isinstance(raw, dict):
            raise CassetteError("Cassette line must decode to a JSON object.")
        for required in ("case_id", "fingerprint", "request", "response"):
            if required not in raw:
                raise CassetteError(f"Cassette entry missing required key '{required}'.")
        if not isinstance(raw["request"], dict):
            raise CassetteError("Cassette entry field 'request' must be a JSON object.")
        if not isinstance(raw["response"], dict):
            raise CassetteError("Cassette entry field 'response' must be a JSON object.")
        meta_raw = raw.get("meta")
        if meta_raw is not None and not isinstance(meta_raw, dict):
            raise CassetteError("Cassette entry field 'meta' must be a JSON object.")
        return cls(
            case_id=str(raw["case_id"]),
            fingerprint=str(raw["fingerprint"]),
            request=dict(raw["request"]),
            response=dict(raw["response"]),
            meta=dict(meta_raw or {}),
        )


class Cassette:
    """JSONL cassette supporting record, update, replay, and strict modes."""

    def __init__(self, path: str | Path, mode: CassetteMode = "replay") -> None:
        if mode not in ("record", "replay", "strict", "update"):
            raise ValueError(f"Unsupported cassette mode: {mode!r}")
        self.path = Path(path)
        self.mode: CassetteMode = mode
        self._by_fingerprint: dict[str, CassetteEntry] = {}
        self._by_case_id: dict[str, CassetteEntry] = {}
        if self.path.is_file():
            self._load()

    def _load(self) -> None:
        try:
            content = self.path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            raise CassetteError(f"Cannot read cassette {self.path}: {exc}") from exc
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                decoded = json.loads(line)
            except json.JSONDecodeError as exc:
                raise CassetteError(
                    f"Malformed JSON in cassette {self.path} line {line_no}: {exc}"
                ) from exc
            entry = CassetteEntry.from_dict(decoded)
            prior = self._by_case_id.get(entry.case_id)
            self._by_case_id[entry.case_id] = entry
            if prior is not None and prior.fingerprint != entry.fingerprint:
                if not any(
                    e.fingerprint == prior.fingerprint for e in self._by_case_id.values()
                ):
                    self._by_fingerprint.pop(prior.fingerprint, None)
            self._by_fingerprint[entry.fingerprint] = entry

    @property
    def entries(self) -> list[CassetteEntry]:
        return list(self._by_case_id.values())

    def _rewrite(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(f".{self.path.name}.tmp")
        lines = [canonical_json(e.to_dict()) + "\n" for e in self._by_case_id.values()]
        tmp_path.write_text("".join(lines), encoding="utf-8")
        tmp_path.replace(self.path)

    def record(
        self,
        case_id: str,
        request: dict[str, Any],
        response: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
    ) -> CassetteEntry:
        """Record a request/response entry, replacing in place if case_id already exists."""
        fp = fingerprint_request(request)
        entry = CassetteEntry(
            case_id=case_id,
            fingerprint=fp,
            request=request,
            response=response,
            meta=dict(meta or {}),
        )
        prior = self._by_case_id.get(case_id)
        if prior is not None:
            old_fp = prior.fingerprint
            self._by_case_id[case_id] = entry
            if old_fp != fp and not any(
                e.fingerprint == old_fp for e in self._by_case_id.values()
            ):
                self._by_fingerprint.pop(old_fp, None)
            self._by_fingerprint[fp] = entry
            self._rewrite()
            return entry

        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(canonical_json(entry.to_dict()) + "\n")
        self._by_fingerprint[fp] = entry
        self._by_case_id[case_id] = entry
        return entry

    def lookup(self, case_id: str, request: dict[str, Any]) -> CassetteEntry | None:
        """Look up a recorded entry, enforcing mode semantics on miss or drift."""
        fp = fingerprint_request(request)
        exact = self._by_fingerprint.get(fp)
        if exact is not None:
            return exact

        prior = self._by_case_id.get(case_id)
        if prior is not None:
            diffs = diff_mappings(prior.request, request)
            detail = "; ".join(diffs) if diffs else "fingerprint mismatch"
            if self.mode in ("strict", "replay"):
                raise CassetteMismatchError(
                    f"Cassette drift for case '{case_id}' "
                    f"(expected {prior.fingerprint[:12]}, got {fp[:12]}): {detail}"
                )
            return None

        if self.mode == "strict":
            raise CassetteMissingError(
                f"No cassette entry found for case '{case_id}' (fingerprint {fp[:12]}) "
                f"in {self.path}."
            )
        return None
