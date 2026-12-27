"""Move a verified quarantine tree to an empty destination."""

from __future__ import annotations

import shutil
from pathlib import Path

from model_quarantine.errors import ModelQuarantineError
from model_quarantine.hashutil import sha256_file
from model_quarantine.inventory import list_regular_files
from model_quarantine.models import FileDigest


def resolved(path: Path) -> Path:
    expanded = path.expanduser()
    absolute = expanded if expanded.is_absolute() else Path.cwd() / expanded
    if absolute.exists() or absolute.is_symlink():
        return absolute.resolve()
    return absolute.parent.resolve() / absolute.name


def assert_dest_ready(dest: Path, source: Path) -> None:
    if dest.is_symlink():
        raise ModelQuarantineError(f"destination must not be a symlink: {dest}")
    dst = resolved(dest)
    src = source.resolve()
    if dst == src or src.is_relative_to(dst) or dst.is_relative_to(src):
        raise ModelQuarantineError(f"destination overlaps quarantine: {dest}")
    if dest.exists():
        if not dest.is_dir():
            raise ModelQuarantineError(f"destination exists and is not a directory: {dest}")
        if any(dest.iterdir()):
            raise ModelQuarantineError(f"destination is not empty: {dest}")


def reverify(tree: Path, expected: list[FileDigest]) -> None:
    current = {
        path.relative_to(tree).as_posix(): path for path in list_regular_files(tree)
    }
    wanted = {item.path: item for item in expected}
    if set(current) != set(wanted):
        raise ModelQuarantineError("quarantine files changed before placement")
    for rel, item in wanted.items():
        path = current[rel]
        if path.stat().st_size != item.size or sha256_file(path) != item.sha256:
            raise ModelQuarantineError(f"{rel}: hash changed before placement")


def place_tree(tree: Path, dest: Path, expected: list[FileDigest]) -> Path:
    assert_dest_ready(dest, tree)
    reverify(tree, expected)
    if not dest.exists():
        dest.mkdir(parents=True)
    for item in expected:
        src = tree / item.path
        target = dest / item.path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(target))
    placed = {
        path.relative_to(dest).as_posix(): sha256_file(path)
        for path in list_regular_files(dest)
    }
    wanted = {item.path: item.sha256 for item in expected}
    if placed != wanted:
        raise ModelQuarantineError("placed files do not match the verified hashes")
    return dest
