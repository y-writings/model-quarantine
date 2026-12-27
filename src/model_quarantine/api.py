"""Small library surface for mlx-d1 and comfyui-workflows (next phase)."""

from __future__ import annotations

from pathlib import Path

from model_quarantine.cache import Allowlist, result_from_cache
from model_quarantine.checker import check_path
from model_quarantine.config import Settings, load_settings
from model_quarantine.errors import UnverifiedModelError
from model_quarantine.hashutil import content_digest, digest_files, tool_fingerprint
from model_quarantine.hub import LiveHubClient
from model_quarantine.inventory import iter_files, logical_path, parse_hf_cache_identity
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
    repo, revision = parse_hf_cache_identity(target)
    files = iter_files(target)
    digest_root = target if target.is_dir() else target.parent
    digests = digest_files(digest_root, files)
    digest = content_digest(digests)
    policy = trust_digest(load_trust_list(settings.trust_path))
    store = Allowlist(settings.allowlist_path)
    cached = store.lookup(
        repo,
        revision,
        digest,
        digests,
        base=None,
        trust_digest=policy,
        tools=tool_fingerprint(),
        # An unfinished origin check is not a completed verification.
        require_origin_verified=True,
    )
    if cached is None:
        return None
    return result_from_cache(
        cached,
        path=str(target),
        files=digests,
        approval=store.approval_for(digest),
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
