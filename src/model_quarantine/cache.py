"""Allowlist / result cache.

A cached verdict is reusable only when every input that can change it still
matches: requested origin, file hashes, --base, effective trust policy, and
scanner/checker versions. An entry whose origin check never finished is not
reused by a later online request.
"""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from model_quarantine.hashutil import cache_key, tool_fingerprint, tool_versions
from model_quarantine.inventory import has_directory_symlink
from model_quarantine.models import Approval, CheckResult, FileDigest, LayerResult, Verdict
from model_quarantine.version import __version__


class Allowlist:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._data: dict[str, Any] = {"entries": {}, "approvals": {}}
        self.load()

    @contextmanager
    def _locked(self, exclusive: bool) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_name(self.path.name + ".lock")
        with lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def load(self) -> None:
        if not self.path.is_file():
            self._data = {"entries": {}, "approvals": {}}
            return
        with self.path.open(encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError(f"{self.path} is not a JSON object")
        data.setdefault("entries", {})
        data.setdefault("approvals", {})
        self._data = data

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=self.path.name + ".",
            suffix=".tmp",
            dir=self.path.parent,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._data, fh, indent=2, sort_keys=True)
                fh.write("\n")
            Path(tmp_name).replace(self.path)
        except Exception:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def _mutate(self, apply: Callable[[], None]) -> None:
        with self._locked(exclusive=True):
            self.load()
            apply()
            self.save()

    def lookup(
        self,
        repo: str | None,
        revision: str | None,
        digest: str,
        files: list[FileDigest],
        base: str | None = None,
        *,
        trust_digest: str,
        tools: str | None = None,
        require_origin_verified: bool = False,
        base_digest: str | None = None,
    ) -> dict[str, Any] | None:
        with self._locked(exclusive=False):
            self.load()
            return self._lookup_unlocked(
                repo,
                revision,
                digest,
                files,
                base=base,
                trust_digest=trust_digest,
                tools=tools,
                require_origin_verified=require_origin_verified,
                base_digest=base_digest,
            )

    def _lookup_unlocked(
        self,
        repo: str | None,
        revision: str | None,
        digest: str,
        files: list[FileDigest],
        base: str | None = None,
        *,
        trust_digest: str,
        tools: str | None = None,
        require_origin_verified: bool = False,
        base_digest: str | None = None,
    ) -> dict[str, Any] | None:
        current = {f.path: f.sha256 for f in files}
        tools = tools or tool_fingerprint()
        current_tools = tool_versions()

        def valid(entry: dict[str, Any] | None) -> dict[str, Any] | None:
            if not entry:
                return None
            if entry.get("checker_version") != __version__:
                return None
            if (entry.get("tool_versions") or {}) != current_tools:
                return None
            if (entry.get("tools") or tool_fingerprint(entry.get("tool_versions") or {})) != tools:
                return None
            if (entry.get("files") or {}) != current:
                return None
            if entry.get("content_digest") != digest:
                return None
            if (entry.get("base") or None) != (base or None):
                return None
            if (entry.get("base_digest") or None) != (base_digest or None):
                return None
            if (entry.get("trust_digest") or None) != trust_digest:
                return None
            if require_origin_verified and not entry.get("origin_verified"):
                return None
            return entry

        key = cache_key(repo, revision, digest, base, trust_digest, tools, base_digest)
        hit = valid(self._data["entries"].get(key))
        if hit:
            return hit
        # Origin-unspecified lookups (plain local path) may reuse a prior
        # result for the same bytes and the same verdict inputs.
        if repo is None and revision is None:
            for entry in self._data["entries"].values():
                found = valid(entry)
                if found:
                    return found
        return None

    def approval_for(self, digest: str) -> Approval | None:
        with self._locked(exclusive=False):
            self.load()
            raw = self._data["approvals"].get(digest)
        if not raw:
            return None
        return Approval(
            reason=raw["reason"],
            approved_at=raw["approved_at"],
            files=dict(raw.get("files") or {}),
            content_digest=raw.get("content_digest") or digest,
        )

    def store_result(self, result: CheckResult) -> None:
        tools = result.tools or tool_fingerprint()
        key = cache_key(
            result.repo,
            result.revision,
            result.content_digest,
            result.base,
            result.trust_digest,
            tools,
            result.base_digest,
        )
        entry = {
            "repo": result.repo,
            "revision": result.revision,
            "base": result.base,
            "base_digest": result.base_digest,
            "path": result.path,
            "content_digest": result.content_digest,
            "files": {f.path: f.sha256 for f in result.files},
            "verdict": result.verdict.value,
            "layers": [layer.to_dict() for layer in result.layers],
            "notes": list(result.notes),
            "checker_version": result.checker_version,
            "trust_digest": result.trust_digest,
            "tool_versions": dict(result.tool_versions or tool_versions()),
            "tools": tools,
            "origin_verified": bool(result.origin_verified),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

        def apply() -> None:
            self._data["entries"][key] = entry

        self._mutate(apply)

    def record_approval(self, result: CheckResult, reason: str) -> Approval:
        reason = reason.strip()
        if not reason:
            raise ValueError("approval requires a non-empty reason")
        approval = Approval(
            reason=reason,
            approved_at=datetime.now(timezone.utc).isoformat(),
            files={f.path: f.sha256 for f in result.files},
            content_digest=result.content_digest,
        )

        def apply() -> None:
            self._data["approvals"][result.content_digest] = approval.to_dict()

        self._mutate(apply)
        return approval


def result_from_cache(
    entry: dict[str, Any],
    *,
    path: str,
    files: list[FileDigest],
    approval: Approval | None,
) -> CheckResult:
    layers = [
        LayerResult(
            layer=item["layer"],
            title=item["title"],
            verdict=Verdict(item["verdict"]),
            reason=item["reason"],
            details=list(item.get("details") or []),
        )
        for item in entry.get("layers") or []
    ]
    verdict = Verdict(entry["verdict"])
    approved = approval is not None and approval.content_digest == entry["content_digest"]
    usable = (verdict is Verdict.PASS or approved) and not has_directory_symlink(Path(path))
    return CheckResult(
        path=path,
        repo=entry.get("repo"),
        revision=entry.get("revision"),
        base=entry.get("base"),
        base_digest=entry.get("base_digest"),
        verdict=verdict,
        layers=layers,
        files=files,
        content_digest=entry["content_digest"],
        usable=usable,
        approved=approved,
        approval=approval if approved else None,
        cache_hit=True,
        checker_version=entry.get("checker_version") or __version__,
        notes=list(entry.get("notes") or []),
        trust_digest=entry.get("trust_digest"),
        tool_versions=dict(entry.get("tool_versions") or {}),
        tools=entry.get("tools"),
        origin_verified=bool(entry.get("origin_verified")),
    )
