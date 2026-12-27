"""Quarantine download and placement. FAIL/WARN stay invisible to loaders."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from model_quarantine.config import Settings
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


def place_if_usable(result: CheckResult, source: Path, dest: Path) -> Path | None:
    if not result.usable:
        return None
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(source, dest, ignore=shutil.ignore_patterns(META_NAME))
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
