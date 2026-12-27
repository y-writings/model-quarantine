"""Walk a model directory and classify files without executing them."""

from __future__ import annotations

import os
from pathlib import Path

SKIP_DIR_NAMES = {".git", ".cache", "__pycache__", ".mq", ".huggingface"}
SKIP_FILE_NAMES = {".mq-meta.json"}

PICKLE_SUFFIXES = {".bin", ".pt", ".ckpt", ".pkl", ".pth", ".pickle"}
WEIGHT_SUFFIXES = PICKLE_SUFFIXES | {".safetensors", ".gguf", ".npz", ".onnx", ".h5", ".msgpack"}
TEMPLATE_NAMES = {
    "chat_template.jinja",
    "chat_template.json",
    "tokenizer_config.json",
}


def is_skipped(path: Path) -> bool:
    return any(part in SKIP_DIR_NAMES for part in path.parts) or path.name in SKIP_FILE_NAMES


def logical_path(path: Path) -> Path:
    """Absolute path that keeps the caller's filename.

    Hugging Face cache snapshots store weights as
    ``snapshots/<rev>/model.safetensors -> ../../blobs/<hash>``.
    Resolving the final symlink would drop the repo, revision, and suffix.
    Parent components are still resolved so ``..`` and directory symlinks
    collapse, while bytes are read through the file symlink as usual.
    """
    expanded = path.expanduser()
    absolute = expanded if expanded.is_absolute() else Path.cwd() / expanded
    try:
        parent = absolute.parent.resolve()
    except OSError:
        parent = absolute.parent
    return parent / absolute.name


def _walk(root: Path) -> tuple[list[Path], list[Path]]:
    """Return regular files and directory symlinks without following the latter."""
    files: list[Path] = []
    dir_symlinks: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        kept: list[str] = []
        for name in dirnames:
            child = base / name
            if name in SKIP_DIR_NAMES:
                continue
            if child.is_symlink():
                dir_symlinks.append(child)
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            path = base / name
            if path.name in SKIP_FILE_NAMES:
                continue
            if path.is_file():
                files.append(path)
    files.sort()
    dir_symlinks.sort()
    return files, dir_symlinks


def directory_symlinks(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    _files, links = _walk(root)
    return links


def has_directory_symlink(path: Path) -> bool:
    # A file target is only itself. Sibling directories are outside that boundary.
    if not path.is_dir():
        return False
    return bool(directory_symlinks(path))


def inventory_digest_root(path: Path) -> Path:
    """Directory that file digests are relative to.

    Inside a Hugging Face snapshot, paths stay relative to the snapshot root
    so two components with the same filenames do not share a cache identity.
    """
    snapshot = hf_snapshot_root(path)
    if snapshot is not None:
        return snapshot
    return path if path.is_dir() else path.parent


def hf_snapshot_root(path: Path) -> Path | None:
    """Return the snapshots/<rev> directory that contains path, if any."""
    logical = logical_path(path)
    parts = logical.parts
    for i, part in enumerate(parts):
        if part.startswith("models--") and i + 2 < len(parts) and parts[i + 1] == "snapshots":
            return Path(*parts[: i + 3])
    return None


def iter_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    files, _links = _walk(root)
    return files


def looks_like_model_dir(path: Path) -> bool:
    if path.is_file():
        return path.suffix.lower() in WEIGHT_SUFFIXES or path.name in TEMPLATE_NAMES
    if not path.is_dir():
        return False
    markers = (
        "config.json",
        "tokenizer_config.json",
        "model.safetensors",
        "pytorch_model.bin",
    )
    if any((path / name).exists() for name in markers):
        return True
    for child in path.iterdir():
        if child.is_file() and child.suffix.lower() in WEIGHT_SUFFIXES:
            return True
    return False


def find_model_roots(root: Path) -> list[Path]:
    """Find model directories under HF cache, LM Studio, ComfyUI models/, or a plain folder."""
    root = logical_path(root)
    if root.is_dir():
        root = root.resolve()
    if looks_like_model_dir(root):
        return [root]

    found: list[Path] = []

    def add(candidate: Path) -> None:
        resolved = candidate.resolve() if candidate.exists() else candidate
        if any(resolved == existing.resolve() or resolved.is_relative_to(existing) for existing in found):
            return
        found.append(candidate)

    # Hugging Face cache layout: models--org--name/snapshots/<rev>/
    # The scanned root may itself be the repo cache directory, or that
    # directory may sit below the scanned root.
    snapshot_dirs: list[Path] = []
    if (root / "snapshots").is_dir() and not (root / "snapshots").is_symlink():
        snapshot_dirs.append(root / "snapshots")
    for snapshots in root.rglob("snapshots"):
        if not snapshots.is_dir() or snapshots.is_symlink():
            continue
        if is_skipped(snapshots.relative_to(root)):
            continue
        snapshot_dirs.append(snapshots)
    seen_snapshots: set[Path] = set()
    for snapshots in snapshot_dirs:
        resolved = snapshots.resolve()
        if resolved in seen_snapshots:
            continue
        seen_snapshots.add(resolved)
        if not snapshots.parent.name.startswith("models--"):
            continue
        for snap in sorted(snapshots.iterdir()):
            if not snap.is_dir() or snap.is_symlink():
                continue
            if looks_like_model_dir(snap):
                add(snap)
                continue
            # Diffusers-style snapshots keep components in subdirectories and
            # have no root-level weights. Search those components before the
            # ordinary pass skips every path under snapshots/.
            for dirpath in sorted(p for p in snap.rglob("*") if p.is_dir()):
                if dirpath.is_symlink():
                    continue
                rel = dirpath.relative_to(snap)
                if any(part in SKIP_DIR_NAMES for part in rel.parts):
                    continue
                if looks_like_model_dir(dirpath):
                    add(dirpath)

    for dirpath in sorted(p for p in root.rglob("*") if p.is_dir()):
        rel = dirpath.relative_to(root)
        if any(part in SKIP_DIR_NAMES or part == "snapshots" for part in rel.parts):
            continue
        if looks_like_model_dir(dirpath):
            # Prefer the directory itself, not nested children already covered.
            add(dirpath)
    # Also pick up standalone GGUF files that are not inside a model dir.
    for gguf in sorted(root.rglob("*.gguf")):
        if is_skipped(gguf.relative_to(root)):
            continue
        add(gguf)
    return found


def parse_hf_cache_identity(path: Path) -> tuple[str | None, str | None]:
    """Return (repo, revision) when path sits in a Hugging Face cache snapshot."""
    parts = logical_path(path).parts
    for i, part in enumerate(parts):
        if part.startswith("models--") and i + 2 < len(parts) and parts[i + 1] == "snapshots":
            repo = part[len("models--") :].replace("--", "/")
            revision = parts[i + 2]
            return repo, revision
    return None, None
