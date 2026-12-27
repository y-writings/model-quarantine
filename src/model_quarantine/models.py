"""Check result types for the CLI and JSON output."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from model_quarantine.version import __version__


class Verdict(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_WARN = 2
EXIT_UNCHECKED = 3
EXIT_ERROR = 4

HASH_NOTE = "ハッシュ一致は HF 上のそのリビジョンと同一という意味で、安全の保証ではない"


def worse(a: Verdict, b: Verdict) -> Verdict:
    order = {Verdict.PASS: 0, Verdict.WARN: 1, Verdict.FAIL: 2}
    return a if order[a] >= order[b] else b


@dataclass
class InventoryFile:
    path: str
    size: int
    blob_id: str
    lfs_oid: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileDigest:
    path: str
    sha256: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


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
    repo: str
    revision: str
    files: list[FileDigest]

    def to_dict(self) -> dict[str, Any]:
        return {
            "reason": self.reason,
            "approved_at": self.approved_at,
            "repo": self.repo,
            "revision": self.revision,
            "files": [item.to_dict() for item in self.files],
        }


@dataclass
class CheckResult:
    quarantine_id: str
    repo: str
    revision: str
    verdict: Verdict
    layers: list[LayerResult]
    files: list[FileDigest]
    inventory: list[InventoryFile]
    usable: bool
    dest: str | None = None
    placed_at: str | None = None
    approved: bool = False
    approval: Approval | None = None
    checker_version: str = __version__
    notes: list[str] = field(default_factory=list)

    def exit_code(self) -> int:
        if self.usable:
            return EXIT_PASS
        if self.verdict is Verdict.WARN:
            return EXIT_WARN
        if self.verdict is Verdict.FAIL:
            return EXIT_FAIL
        return EXIT_ERROR

    def to_dict(self) -> dict[str, Any]:
        return {
            "quarantine_id": self.quarantine_id,
            "repo": self.repo,
            "revision": self.revision,
            "verdict": self.verdict.value,
            "usable": self.usable,
            "approved": self.approved,
            "approval": self.approval.to_dict() if self.approval else None,
            "dest": self.dest,
            "placed_at": self.placed_at,
            "checker_version": self.checker_version,
            "files": [item.to_dict() for item in self.files],
            "inventory": [item.to_dict() for item in self.inventory],
            "layers": [layer.to_dict() for layer in self.layers],
            "notes": list(self.notes),
            "disclaimer": HASH_NOTE,
        }


def combine_verdict(layers: list[LayerResult]) -> Verdict:
    current = Verdict.PASS
    for layer in layers:
        current = worse(current, layer.verdict)
    return current
