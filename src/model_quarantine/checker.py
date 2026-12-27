"""Run L0–L3, consult the cache, and apply recorded approvals."""

from __future__ import annotations

from pathlib import Path

from model_quarantine.cache import Allowlist, result_from_cache
from model_quarantine.config import Settings
from model_quarantine.hashutil import content_digest, digest_files
from model_quarantine.hub import HubClient
from model_quarantine.inventory import iter_files, parse_hf_cache_identity
from model_quarantine.layers.l0_format import check_l0
from model_quarantine.layers.l1_origin import check_l1
from model_quarantine.layers.l2_template import check_l2
from model_quarantine.layers.l3_code import check_l3
from model_quarantine.models import CheckResult, Verdict, combine_verdict
from model_quarantine.trust import load_trust_list
from model_quarantine.version import __version__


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
    path = path.expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(path)

    inferred_repo, inferred_rev = parse_hf_cache_identity(path)
    repo = repo or inferred_repo
    revision = revision or inferred_rev

    root = path if path.is_dir() else path.parent
    files_on_disk = iter_files(path)
    digest_root = path if path.is_dir() else path.parent
    digests = digest_files(digest_root, files_on_disk)
    digest = content_digest(digests)

    store = allowlist or Allowlist(settings.allowlist_path)
    approval = store.approval_for(digest)

    if use_cache:
        cached = store.lookup(repo, revision, digest, digests, base=base)
        if cached is not None:
            result = result_from_cache(cached, path=str(path), files=digests, approval=approval)
            return result

    trusted = load_trust_list(settings.trust_path)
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
        check_l2(path, base=base),
        check_l3(path),
    ]
    verdict = combine_verdict(layers)
    approved = approval is not None
    usable = verdict is Verdict.PASS or approved
    notes = [
        "チェックを通っても重みに埋め込まれたバックドアが無いことは証明できない。",
        "ハッシュ照合は HF 上のファイルと同一であることだけを示す。",
    ]
    result = CheckResult(
        path=str(path),
        repo=repo,
        revision=revision,
        base=base,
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
    )
    store.store_result(result)
    return result
