"""Quarantine tree checks against the Hub inventory. No symlink following."""

from __future__ import annotations

import os
from pathlib import Path

from model_quarantine.errors import ModelQuarantineError
from model_quarantine.hashutil import git_blob_sha1, sha256_file
from model_quarantine.models import FileDigest, InventoryFile

PICKLE_SUFFIXES = {".bin", ".pt", ".pth", ".ckpt", ".pkl"}
WEIGHT_SUFFIXES = {".safetensors", ".gguf"}
OTHER_WEIGHT_SUFFIXES = {".npz", ".onnx", ".h5", ".msgpack", ".pickle"}


def safe_join(root: Path, rel: str) -> Path:
    if not rel or rel.startswith(("/", "\\")) or "\\" in rel:
        raise ModelQuarantineError(f"inventory path escapes quarantine: {rel!r}")
    parts = Path(rel).parts
    if any(part in {"", ".", ".."} for part in parts):
        raise ModelQuarantineError(f"inventory path escapes quarantine: {rel!r}")
    target = root.joinpath(*parts)
    root_resolved = root.resolve()
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    if not parent.resolve().is_relative_to(root_resolved):
        raise ModelQuarantineError(f"inventory path escapes quarantine: {rel!r}")
    return target


def list_regular_files(root: Path) -> list[Path]:
    if root.is_symlink() or not root.is_dir():
        raise ModelQuarantineError(f"quarantine tree is not a real directory: {root}")
    found: list[Path] = []
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        if base.is_symlink() or not base.resolve().is_relative_to(root_resolved):
            raise ModelQuarantineError(f"path escapes quarantine: {base}")
        for name in dirnames:
            child = base / name
            if child.is_symlink():
                raise ModelQuarantineError(f"symlink is not allowed: {child.relative_to(root)}")
        for name in filenames:
            child = base / name
            rel = child.relative_to(root).as_posix()
            if child.is_symlink():
                raise ModelQuarantineError(f"symlink is not allowed: {rel}")
            if not child.is_file():
                raise ModelQuarantineError(f"not a regular file: {rel}")
            if not child.resolve().is_relative_to(root_resolved):
                raise ModelQuarantineError(f"path escapes quarantine: {rel}")
            found.append(child)
    found.sort(key=lambda path: path.relative_to(root).as_posix())
    return found


def verify_inventory(root: Path, inventory: list[InventoryFile]) -> list[FileDigest]:
    expected = {item.path: item for item in inventory}
    local = {
        path.relative_to(root).as_posix(): path for path in list_regular_files(root)
    }
    extra = sorted(set(local) - set(expected))
    missing = sorted(set(expected) - set(local))
    problems: list[str] = []
    if extra:
        problems.append("inventory に無いファイル: " + ", ".join(extra))
    if missing:
        problems.append("inventory にあるが無いファイル: " + ", ".join(missing))
    digests: list[FileDigest] = []
    for rel, item in sorted(expected.items()):
        path = local.get(rel)
        if path is None:
            continue
        size = path.stat().st_size
        sha = sha256_file(path)
        digests.append(FileDigest(path=rel, sha256=sha, size=size))
        if size != item.size:
            problems.append(f"{rel}: size {size} != inventory {item.size}")
        if item.lfs_oid:
            if sha != item.lfs_oid:
                problems.append(f"{rel}: SHA-256 が LFS oid と一致しない")
        elif git_blob_sha1(path) != item.blob_id:
            problems.append(f"{rel}: git blob oid が一致しない")
    if problems:
        raise ModelQuarantineError("; ".join(problems))
    return digests


def format_problems(root: Path) -> list[str]:
    problems: list[str] = []
    weights = 0
    for path in list_regular_files(root):
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        if suffix in PICKLE_SUFFIXES:
            problems.append(f"{rel}: pickle 形式は受け付けない")
        elif suffix in OTHER_WEIGHT_SUFFIXES:
            problems.append(f"{rel}: 重みは safetensors と GGUF のみ")
        elif suffix in WEIGHT_SUFFIXES:
            weights += 1
    if weights == 0 and not problems:
        problems.append("safetensors または GGUF の重みが無い")
    return problems
