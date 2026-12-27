"""Run L0–L3, consult the cache, and apply recorded approvals."""

from __future__ import annotations

from pathlib import Path

from model_quarantine.cache import Allowlist, result_from_cache
from model_quarantine.config import Settings
from model_quarantine.hashutil import (
    content_digest,
    digest_files,
    local_base_digest,
    remote_base_spec,
    tool_fingerprint,
    tool_versions,
)
from model_quarantine.hub import HubClient
from model_quarantine.inventory import (
    directory_symlinks,
    has_directory_symlink,
    inventory_digest_root,
    iter_files,
    logical_path,
    parse_hf_cache_identity,
)
from model_quarantine.layers.l0_format import check_l0
from model_quarantine.layers.l1_origin import check_l1, origin_verification_complete
from model_quarantine.layers.l2_template import check_l2
from model_quarantine.layers.l3_code import check_l3
from model_quarantine.models import CheckResult, Verdict, combine_verdict
from model_quarantine.trust import load_trust_list, trust_digest
from model_quarantine.version import __version__


def _can_verify_origin(*, repo: str | None, hub: HubClient | None, offline: bool) -> bool:
    return (not offline) and hub is not None and bool(repo)


def check_path(
    path: Path,
    *,
    settings: Settings,
    repo: str | None = None,
    revision: str | None = None,
    hub: HubClient | None = None,
    allowlist: Allowlist | None = None,
    base: str | None = None,
    offline: bool = False,
    use_cache: bool = True,
) -> CheckResult:
    path = logical_path(path)
    if not path.exists():
        raise FileNotFoundError(path)

    inferred_repo, inferred_rev = parse_hf_cache_identity(path)
    repo = repo or inferred_repo
    revision = revision or inferred_rev
    if (
        hub is not None
        and not offline
        and repo
        and (not revision or len(str(revision)) != 40)
    ):
        try:
            revision = hub.resolve_revision(repo, revision)
        except Exception:
            # L1 reports an unresolved revision; do not skip the rest of the check.
            pass

    files_on_disk = iter_files(path)
    digests = digest_files(inventory_digest_root(path), files_on_disk)
    digest = content_digest(digests)

    trusted = load_trust_list(settings.trust_path)
    policy = trust_digest(trusted)
    versions = tool_versions()
    tools = tool_fingerprint(versions)
    online = _can_verify_origin(repo=repo, hub=hub, offline=offline)
    base_digest = local_base_digest(base)
    compare_base = base
    remote = remote_base_spec(base)
    if remote is not None and hub is not None and not offline:
        try:
            pinned = hub.resolve_revision(remote[0], remote[1])
        except Exception:
            pinned = None
        if pinned:
            base_digest = pinned
            compare_base = f"{remote[0]}@{pinned}"

    store = allowlist or Allowlist(settings.allowlist_path)
    approval = store.approval_for(digest)

    # A directory symlink does not change the hashed file set, so a prior
    # PASS must not be reused after one appears.
    if use_cache and path.is_dir() and directory_symlinks(path):
        use_cache = False

    if use_cache:
        cached = store.lookup(
            repo,
            revision,
            digest,
            digests,
            base=base,
            trust_digest=policy,
            tools=tools,
            require_origin_verified=online,
            base_digest=base_digest,
        )
        if cached is not None:
            result = result_from_cache(cached, path=str(path), files=digests, approval=approval)
            return result

    layers = [
        check_l0(path),
        check_l1(
            path,
            repo=repo,
            revision=revision,
            hub=hub,
            trusted=trusted,
            offline=offline,
        ),
        check_l2(path, base=compare_base, offline=offline),
        check_l3(path),
    ]
    verdict = combine_verdict(layers)
    approved = approval is not None
    # A file-digest approval does not cover a later directory symlink.
    usable = (verdict is Verdict.PASS or approved) and not has_directory_symlink(path)
    notes = [
        "チェックを通っても重みに埋め込まれたバックドアが無いことは証明できない。",
        "ハッシュ照合は HF 上のファイルと同一であることだけを示す。",
    ]
    l1 = next(layer for layer in layers if layer.layer == "L1")
    result = CheckResult(
        path=str(path),
        repo=repo,
        revision=revision,
        base=base,
        base_digest=base_digest,
        verdict=verdict,
        layers=layers,
        files=digests,
        content_digest=digest,
        usable=usable,
        approved=approved,
        approval=approval if approved else None,
        cache_hit=False,
        checker_version=__version__,
        notes=notes,
        trust_digest=policy,
        tool_versions=versions,
        tools=tools,
        origin_verified=origin_verification_complete(
            l1, repo=repo, hub=hub, offline=offline
        ),
    )
    store.store_result(result)
    return result
