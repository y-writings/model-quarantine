"""L1: pin revision, compare hashes with the Hub, check the trust list.

A hash match means the local bytes are identical to the Hugging Face revision.
It is not a statement that the model is safe.
"""

from __future__ import annotations

from pathlib import Path

from model_quarantine.hashutil import git_blob_sha1, sha256_file
from model_quarantine.hub import HubClient
from model_quarantine.inventory import hf_snapshot_root, iter_files, logical_path
from model_quarantine.models import LayerResult, Verdict
from model_quarantine.trust import is_trusted, publisher_of

HASH_NOTE = "HF と同一という意味で、安全の保証ではない"
API_UNREADABLE = "HF API を読めない"


def origin_verification_complete(
    result: LayerResult,
    *,
    repo: str | None,
    hub: HubClient | None,
    offline: bool,
) -> bool:
    """True when L1 finished a Hub hash comparison for this request."""
    if offline or hub is None or not repo:
        return False
    if API_UNREADABLE in result.reason:
        return False
    if "ハッシュ未照合" in result.reason or "repo が不明" in result.reason:
        return False
    return True


def check_l1(
    root: Path,
    *,
    repo: str | None,
    revision: str | None,
    hub: HubClient | None,
    trusted: set[str],
    offline: bool = False,
) -> LayerResult:
    details: list[str] = []
    root = logical_path(root)
    files = iter_files(root) if root.is_dir() else [root]
    snapshot = hf_snapshot_root(root)
    if snapshot is not None:
        base = snapshot
    else:
        base = root if root.is_dir() else root.parent

    if not revision or (revision and len(revision) != 40):
        details.append("リビジョンが完全なコミットハッシュに固定されていない")

    if not repo:
        return LayerResult(
            "L1",
            "出どころ",
            Verdict.WARN,
            "repo が不明なため HF とのハッシュ照合ができない",
            details,
        )

    trusted_pub = is_trusted(repo, trusted)
    pub = publisher_of(repo) or repo
    if trusted_pub:
        origin_note = f"信頼リストの配布元 ({pub})"
    else:
        origin_note = f"信頼リスト外の配布元 ({pub})"

    if offline or hub is None:
        verdict = Verdict.WARN
        reason = f"{origin_note}、オフラインのためハッシュ未照合"
        if not trusted_pub:
            verdict = Verdict.WARN
        return LayerResult("L1", "出どころ", verdict, reason, details)

    if not revision:
        return LayerResult(
            "L1",
            "出どころ",
            Verdict.FAIL,
            "リビジョンを解決できない",
            details,
        )

    try:
        remote_files = hub.list_files(repo, revision)
    except Exception as exc:  # noqa: BLE001
        return LayerResult(
            "L1",
            "出どころ",
            Verdict.WARN,
            f"{API_UNREADABLE}: {exc}",
            details,
        )

    remote_by_path = {item.path: item for item in remote_files}
    mismatches: list[str] = []
    matched = 0
    local_rels = []
    for path in files:
        rel = path.relative_to(base).as_posix() if path.is_relative_to(base) else path.name
        local_rels.append(rel)
        remote = remote_by_path.get(rel)
        if remote is None:
            # Extra local files (sidecar metadata already skipped) are a mismatch.
            mismatches.append(f"{rel}: HF のこのリビジョンに無い")
            continue
        if remote.sha256:
            local = sha256_file(path)
            if local != remote.sha256:
                mismatches.append(f"{rel}: SHA-256 不一致 (local {local[:12]}… HF {remote.sha256[:12]}…)")
            else:
                matched += 1
        else:
            local_blob = git_blob_sha1(path)
            if local_blob != remote.blob_id:
                mismatches.append(f"{rel}: git blob 不一致")
            else:
                matched += 1

    missing = [item.path for item in remote_files if item.path not in set(local_rels)]
    # Missing remote files can be OK if the user downloaded a subset; warn rather than fail.
    if missing:
        details.append(f"ローカルに無い Hub ファイルが {len(missing)} 件")

    if mismatches:
        details.extend(mismatches)
        return LayerResult(
            "L1",
            "出どころ",
            Verdict.FAIL,
            "ハッシュが HF と一致しない（ブロック）",
            details,
        )

    details.append(f"照合したファイル {matched} 件。{HASH_NOTE}")
    details.append("署名: 未検証（署名付きモデルがまだ少ないため情報表示のみ）")

    if not trusted_pub:
        return LayerResult(
            "L1",
            "出どころ",
            Verdict.WARN,
            f"{origin_note}、ハッシュは HF と一致（{HASH_NOTE}）",
            details,
        )
    if not revision or len(revision) != 40:
        return LayerResult(
            "L1",
            "出どころ",
            Verdict.WARN,
            f"{origin_note}、ハッシュは HF と一致、リビジョン未固定",
            details,
        )
    return LayerResult(
        "L1",
        "出どころ",
        Verdict.PASS,
        f"{origin_note}、SHA-256 が HF と一致（{HASH_NOTE}）",
        details,
    )
