"""Shared result types for CLI JSON and later library callers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from model_quarantine.version import __version__


class Verdict(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    UNCHECKED = "UNCHECKED"


# Exit codes from the issue: 0 PASS, 1 FAIL, 2 WARN, 3 unchecked, 4 tool error.
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_WARN = 2
EXIT_UNCHECKED = 3
EXIT_ERROR = 4


def aggregate_exit_code(results: list["CheckResult"]) -> int:
    """Worst unapproved verdict wins. Numeric exit codes are not severity order."""
    if not results:
        return EXIT_UNCHECKED
    worst_code = EXIT_PASS
    severity = {
        EXIT_PASS: 0,
        EXIT_UNCHECKED: 1,
        EXIT_WARN: 2,
        EXIT_FAIL: 3,
        EXIT_ERROR: 4,
    }
    for result in results:
        code = result.exit_code()
        if severity[code] > severity[worst_code]:
            worst_code = code
    return worst_code


def worse(a: Verdict, b: Verdict) -> Verdict:
    order = {
        Verdict.PASS: 0,
        Verdict.UNCHECKED: 1,
        Verdict.WARN: 2,
        Verdict.FAIL: 3,
    }
    return a if order[a] >= order[b] else b


@dataclass
class FileDigest:
    path: str
    sha256: str
    size: int


@dataclass
class LayerResult:
    layer: str
    title: str
    verdict: Verdict
    reason: str
    details: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "title": self.title,
            "verdict": self.verdict.value,
            "reason": self.reason,
            "details": list(self.details),
        }


@dataclass
class Approval:
    reason: str
    approved_at: str
    files: dict[str, str]
    content_digest: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CheckResult:
    path: str
    repo: str | None
    revision: str | None
    verdict: Verdict
    layers: list[LayerResult]
    files: list[FileDigest]
    content_digest: str
    usable: bool
    approved: bool = False
    approval: Approval | None = None
    cache_hit: bool = False
    placed_at: str | None = None
    quarantine_path: str | None = None
    checker_version: str = __version__
    notes: list[str] = field(default_factory=list)
    base: str | None = None
    base_digest: str | None = None
    trust_digest: str | None = None
    tool_versions: dict[str, str] = field(default_factory=dict)
    tools: str | None = None
    origin_verified: bool = False

    def exit_code(self) -> int:
        if self.usable:
            return EXIT_PASS
        if self.verdict is Verdict.FAIL:
            return EXIT_FAIL
        if self.verdict is Verdict.WARN:
            return EXIT_WARN
        if self.verdict is Verdict.UNCHECKED:
            return EXIT_UNCHECKED
        return EXIT_PASS

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "repo": self.repo,
            "revision": self.revision,
            "base": self.base,
            "base_digest": self.base_digest,
            "trust_digest": self.trust_digest,
            "tool_versions": dict(self.tool_versions),
            "origin_verified": self.origin_verified,
            "verdict": self.verdict.value,
            "usable": self.usable,
            "approved": self.approved,
            "approval": self.approval.to_dict() if self.approval else None,
            "cache_hit": self.cache_hit,
            "placed_at": self.placed_at,
            "quarantine_path": self.quarantine_path,
            "checker_version": self.checker_version,
            "content_digest": self.content_digest,
            "files": [asdict(f) for f in self.files],
            "layers": [layer.to_dict() for layer in self.layers],
            "notes": list(self.notes),
            "disclaimer": (
                "Hash match means the local files are identical to the Hugging Face "
                "revision. That is not a guarantee that the model is safe."
            ),
        }


def combine_verdict(layers: list[LayerResult]) -> Verdict:
    current = Verdict.PASS
    for layer in layers:
        current = worse(current, layer.verdict)
    return current
