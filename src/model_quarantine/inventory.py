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
    for snapshots in root.glob("models--*/snapshots"):
        if snapshots.is_dir():
            for snap in sorted(snapshots.iterdir()):
                if snap.is_dir() and looks_like_model_dir(snap):
                    add(snap)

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
