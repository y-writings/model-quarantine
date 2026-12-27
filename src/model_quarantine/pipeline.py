"""Pull into a fresh quarantine, check the Hub inventory, place only PASS."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from model_quarantine.config import Settings
from model_quarantine.errors import ModelQuarantineError
from model_quarantine.hub import HubClient, normalize_revision, parse_pull_target
from model_quarantine.inventory import format_problems, safe_join, verify_inventory
from model_quarantine.layers.l1_origin import check_l1
from model_quarantine.layers.l2_template import check_l2
from model_quarantine.layers.l3_code import check_l3
from model_quarantine.models import (
    Approval,
    CheckResult,
    FileDigest,
    InventoryFile,
    LayerResult,
    Verdict,
    combine_verdict,
)
from model_quarantine.place import assert_dest_ready, place_tree, resolved
from model_quarantine.trust import load_trust_list

META_NAME = "meta.json"


def slot_dir(settings: Settings, quarantine_id: str) -> Path:
    if not quarantine_id or any(ch in quarantine_id for ch in "/\\") or quarantine_id in {".", ".."}:
        raise ModelQuarantineError(f"invalid quarantine id: {quarantine_id!r}")
    return settings.quarantine_dir / quarantine_id


def tree_dir(slot: Path) -> Path:
    return slot / "tree"


def write_meta(slot: Path, payload: dict) -> None:
    (slot / META_NAME).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def read_meta(slot: Path) -> dict:
    path = slot / META_NAME
    if not path.is_file():
        raise ModelQuarantineError(f"quarantine id not found: {slot.name}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ModelQuarantineError(f"quarantine metadata is unreadable: {slot.name}")
    return data


def _inventory_from_meta(meta: dict) -> list[InventoryFile]:
    return [InventoryFile(**item) for item in meta["inventory"]]


def _digests_from_meta(meta: dict) -> list[FileDigest]:
    return [FileDigest(**item) for item in meta.get("files") or []]


def inspect_tree(
    tree: Path,
    *,
    quarantine_id: str,
    repo: str,
    revision: str,
    inventory: list[InventoryFile],
    trusted: set[str],
    dest: str | None,
) -> CheckResult:
    hash_ok = True
    hash_details: list[str] = []
    digests: list[FileDigest] = []
    l0_details: list[str] = []
    try:
        digests = verify_inventory(tree, inventory)
        hash_details.append(f"照合したファイル {len(digests)} 件")
    except ModelQuarantineError as exc:
        hash_ok = False
        l0_details.append(str(exc))
        hash_details.append(str(exc))

    try:
        l0_details.extend(format_problems(tree))
    except ModelQuarantineError as exc:
        hash_ok = False
        l0_details.append(str(exc))

    if l0_details:
        l0 = LayerResult("L0", "形式", Verdict.FAIL, "inventory または形式が一致しない", l0_details)
    else:
        l0 = LayerResult("L0", "形式", Verdict.PASS, "safetensors / GGUF、通常ファイルのみ", [])

    l1 = check_l1(repo=repo, trusted=trusted, hash_ok=hash_ok, hash_details=hash_details)

    if hash_ok and not any("symlink" in item or "escapes" in item for item in l0_details):
        try:
            l2 = check_l2(tree)
            l3 = check_l3(tree)
        except ModelQuarantineError as exc:
            l2 = LayerResult("L2", "template", Verdict.FAIL, "検査できない", [str(exc)])
            l3 = LayerResult("L3", "同梱コード", Verdict.FAIL, "検査できない", [str(exc)])
    else:
        l2 = LayerResult("L2", "template", Verdict.FAIL, "inventory 不一致のため未検査", [])
        l3 = LayerResult("L3", "同梱コード", Verdict.FAIL, "inventory 不一致のため未検査", [])

    layers = [l0, l1, l2, l3]
    verdict = combine_verdict(layers)
    return CheckResult(
        quarantine_id=quarantine_id,
        repo=repo,
        revision=revision,
        verdict=verdict,
        layers=layers,
        files=digests,
        inventory=inventory,
        usable=verdict is Verdict.PASS,
        dest=dest,
    )


def _persist(slot: Path, result: CheckResult, approval: Approval | None = None) -> None:
    write_meta(
        slot,
        {
            "quarantine_id": result.quarantine_id,
            "repo": result.repo,
            "revision": result.revision,
            "dest": result.dest,
            "inventory": [item.to_dict() for item in result.inventory],
            "files": [item.to_dict() for item in result.files],
            "verdict": result.verdict.value,
            "placed_at": result.placed_at,
            "approval": approval.to_dict() if approval else None,
        },
    )


def _maybe_place(result: CheckResult, tree: Path) -> CheckResult:
    if not result.usable or not result.dest:
        return result
    placed = place_tree(tree, Path(result.dest), result.files)
    result.placed_at = str(placed)
    return result


def pull(
    spec: str,
    *,
    dest: Path,
    settings: Settings,
    hub: HubClient,
) -> CheckResult:
    repo, requested = parse_pull_target(spec)
    dest = resolved(dest)
    assert_dest_ready(dest, settings.quarantine_dir)
    if requested is None:
        revision = normalize_revision(hub.resolve_revision(repo, None))
    else:
        revision = requested
    inventory = hub.list_files(repo, revision)
    if not inventory:
        raise ModelQuarantineError(f"HF inventory is empty for {repo}@{revision}")

    quarantine_id = uuid.uuid4().hex
    slot = slot_dir(settings, quarantine_id)
    tree = tree_dir(slot)
    tree.mkdir(parents=True, exist_ok=False)

    download_errors: list[str] = []
    for item in inventory:
        try:
            target = safe_join(tree, item.path)
            hub.download_file(repo, revision, item.path, target)
        except ModelQuarantineError as exc:
            download_errors.append(str(exc))

    trusted = load_trust_list(settings.trust_path)
    result = inspect_tree(
        tree,
        quarantine_id=quarantine_id,
        repo=repo,
        revision=revision,
        inventory=inventory,
        trusted=trusted,
        dest=str(dest),
    )
    if download_errors:
        result.layers[0].details.extend(download_errors)
        result.layers[0].verdict = Verdict.FAIL
        result.layers[0].reason = "inventory または形式が一致しない"
        result.verdict = Verdict.FAIL
        result.usable = False
    _persist(slot, result)
    if result.usable:
        result = _maybe_place(result, tree)
        _persist(slot, result)
    return result


def approve(quarantine_id: str, *, reason: str, settings: Settings) -> CheckResult:
    reason = reason.strip()
    if not reason:
        raise ModelQuarantineError("approve には空でない --reason が必要")
    slot = slot_dir(settings, quarantine_id)
    meta = read_meta(slot)
    if meta.get("placed_at"):
        raise ModelQuarantineError(f"already placed: {quarantine_id}")
    tree = tree_dir(slot)
    inventory = _inventory_from_meta(meta)
    trusted = load_trust_list(settings.trust_path)
    result = inspect_tree(
        tree,
        quarantine_id=quarantine_id,
        repo=meta["repo"],
        revision=meta["revision"],
        inventory=inventory,
        trusted=trusted,
        dest=meta.get("dest"),
    )
    if result.verdict is Verdict.FAIL:
        _persist(slot, result)
        raise ModelQuarantineError("FAIL は承認できない")
    if result.verdict is Verdict.PASS:
        raise ModelQuarantineError("PASS は承認不要")
    recorded = _digests_from_meta(meta)
    if recorded and {(item.path, item.sha256) for item in recorded} != {
        (item.path, item.sha256) for item in result.files
    }:
        raise ModelQuarantineError("quarantine hashes changed since the original check")
    approval = Approval(
        reason=reason,
        approved_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        repo=result.repo,
        revision=result.revision,
        files=list(result.files),
    )
    result.approved = True
    result.approval = approval
    result.usable = True
    result = _maybe_place(result, tree)
    _persist(slot, result, approval)
    return result
