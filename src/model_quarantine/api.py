"""Small library surface for mlx-d1 and comfyui-workflows (next phase)."""

from __future__ import annotations

from pathlib import Path

from model_quarantine.cache import Allowlist, result_from_cache
from model_quarantine.checker import check_path
from model_quarantine.config import Settings, load_settings
from model_quarantine.errors import UnverifiedModelError
from model_quarantine.hashutil import (
    content_digest,
    digest_files,
    remote_base_spec,
    tool_fingerprint,
)
from model_quarantine.hub import LiveHubClient
from model_quarantine.inventory import (
    directory_symlinks,
    inventory_digest_root,
    iter_files,
    logical_path,
    parse_hf_cache_identity,
)
from model_quarantine.place import read_meta
from model_quarantine.models import CheckResult, Verdict
from model_quarantine.trust import load_trust_list, trust_digest


def check(
    path: str | Path,
    *,
    repo: str | None = None,
    revision: str | None = None,
    settings: Settings | None = None,
    offline: bool = False,
) -> CheckResult:
    settings = settings or load_settings()
    hub = None if offline else LiveHubClient(token=settings.hf_token)
    target = logical_path(Path(path))
    inferred_repo, inferred_rev = parse_hf_cache_identity(target)
    meta = read_meta(target) if target.exists() else {}
    repo = repo or inferred_repo or meta.get("repo")
    revision = revision or inferred_rev or meta.get("revision")
    if hub is not None and repo and (not revision or len(str(revision)) != 40):
        revision = hub.resolve_revision(repo, revision)
    return check_path(
        target,
        settings=settings,
        repo=repo,
        revision=revision,
        hub=hub,
        offline=offline,
    )


def lookup(path: str | Path, *, settings: Settings | None = None) -> CheckResult | None:
    """Return a cached result if hashes still match; otherwise None (unchecked)."""
    settings = settings or load_settings()
    target = logical_path(Path(path))
    if not target.exists():
        return None
    if target.is_dir() and directory_symlinks(target):
        return None
    repo, revision = parse_hf_cache_identity(target)
    files = iter_files(target)
    digests = digest_files(inventory_digest_root(target), files)
    digest = content_digest(digests)
    policy = trust_digest(load_trust_list(settings.trust_path))
    store = Allowlist(settings.allowlist_path)
    approval = store.approval_for(digest)
    lookup_kwargs = dict(
        base=None,
        trust_digest=policy,
        tools=tool_fingerprint(),
    )
    cached = store.lookup(
        repo,
        revision,
        digest,
        digests,
        # An unfinished origin check is not a completed verification.
        require_origin_verified=True,
        **lookup_kwargs,
    )
    if cached is None and approval is not None and approval.content_digest == digest:
        # A recorded approval is bound to these bytes and can satisfy a
        # cache-only lookup even when the original check was offline.
        cached = store.lookup(
            repo,
            revision,
            digest,
            digests,
            require_origin_verified=False,
            **lookup_kwargs,
        )
    if cached is None:
        return None
    # A remote --base is mutable unless this lookup can re-resolve it.
    # Cache-only callers must recheck rather than reuse that comparison.
    if remote_base_spec(cached.get("base")) is not None:
        return None
    return result_from_cache(
        cached,
        path=str(target),
        files=digests,
        approval=approval,
    )


def ensure_verified(
    path: str | Path,
    *,
    settings: Settings | None = None,
    inspect_if_missing: bool = True,
    allow_unverified: bool = False,
) -> CheckResult:
    """Return a usable result or raise UnverifiedModelError.

    PASS, or a WARN/FAIL with a recorded reason, counts as usable.
    Unchecked / unapproved WARN / FAIL raise unless allow_unverified is true.
    """
    settings = settings or load_settings()
    result = lookup(path, settings=settings)
    if result is None and inspect_if_missing:
        result = check(path, settings=settings)
    if result is None:
        if allow_unverified:
            return CheckResult(
                path=str(path),
                repo=None,
                revision=None,
                verdict=Verdict.UNCHECKED,
                layers=[],
                files=[],
                content_digest="",
                usable=False,
            )
        raise UnverifiedModelError(f"model is unchecked: {path}")
    if result.usable or allow_unverified:
        return result
    raise UnverifiedModelError(
        f"model is not usable ({result.verdict.value}): {path}",
        result=result,
    )
