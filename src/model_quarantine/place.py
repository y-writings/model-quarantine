"""Quarantine download and placement. FAIL/WARN stay invisible to loaders."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from model_quarantine.config import Settings
from model_quarantine.errors import ModelQuarantineError
from model_quarantine.inventory import SKIP_DIR_NAMES, directory_symlinks
from model_quarantine.models import CheckResult

META_NAME = ".mq-meta.json"


def quarantine_slot(settings: Settings, repo: str, revision: str) -> Path:
    safe_repo = repo.replace("/", "--")
    return settings.quarantine_dir / safe_repo / revision


def write_meta(slot: Path, repo: str, revision: str, dest: str | None) -> None:
    slot.mkdir(parents=True, exist_ok=True)
    payload = {"repo": repo, "revision": revision, "dest": dest}
    (slot / META_NAME).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def read_meta(path: Path) -> dict:
    for candidate in (path / META_NAME, path.parent / META_NAME):
        if candidate.is_file():
            return json.loads(candidate.read_text(encoding="utf-8"))
    return {}


def default_dest(settings: Settings, repo: str, revision: str) -> Path:
    if settings.dest_dir is not None:
        return settings.dest_dir / repo.replace("/", "--") / revision
    # Place beside the usual Hub cache so loaders can find a local dir.
    return settings.cache_home / "huggingface" / "mq" / repo.replace("/", "--") / revision


def _resolved(path: Path) -> Path:
    expanded = path.expanduser()
    absolute = expanded if expanded.is_absolute() else Path.cwd() / expanded
    if absolute.exists() or absolute.is_symlink():
        return absolute.resolve()
    return absolute.parent.resolve() / absolute.name


def _reject_overlapping_dest(source: Path, dest: Path) -> None:
    src = source.resolve()
    dst = _resolved(dest)
    if dst == src or src.is_relative_to(dst) or dst.is_relative_to(src):
        raise ModelQuarantineError(
            f"placement destination overlaps the source: dest={dst} source={src}"
        )


def _copy_verified_tree(source: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=False)
    for dirpath, dirnames, filenames in os.walk(source, followlinks=False):
        base = Path(dirpath)
        rel = base.relative_to(source)
        target_dir = dest / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        kept: list[str] = []
        for name in dirnames:
            child = base / name
            if name in SKIP_DIR_NAMES:
                continue
            if child.is_symlink():
                raise ModelQuarantineError(
                    f"directory symlink is outside the verified set: {child}"
                )
            kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            if name == META_NAME:
                continue
            src_file = base / name
            if src_file.is_symlink() and src_file.is_dir():
                raise ModelQuarantineError(
                    f"directory symlink is outside the verified set: {src_file}"
                )
            shutil.copy2(src_file, target_dir / name, follow_symlinks=True)


def place_if_usable(result: CheckResult, source: Path, dest: Path) -> Path | None:
    if not result.usable:
        return None
    _reject_overlapping_dest(source, dest)
    if source.is_dir() and directory_symlinks(source):
        raise ModelQuarantineError(
            f"refusing to place a model with directory symlinks: {source}"
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        shutil.rmtree(dest)
    _copy_verified_tree(source, dest)
    return dest


def find_local_snapshot(settings: Settings, repo: str, revision: str) -> Path | None:
    candidates = [
        default_dest(settings, repo, revision),
        quarantine_slot(settings, repo, revision),
        settings.cache_home
        / "huggingface"
        / "hub"
        / f"models--{repo.replace('/', '--')}"
        / "snapshots"
        / revision,
    ]
    for path in candidates:
        if path.is_dir():
            return path
    return None
