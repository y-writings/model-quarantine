"""File hashing helpers. SHA-256 is the cache key; git blob SHA-1 covers non-LFS Hub files."""

from __future__ import annotations

import hashlib
from pathlib import Path

from model_quarantine.models import FileDigest

CHUNK = 1024 * 1024


def read_prefix(path: Path, size: int) -> bytes:
    """Read at most `size` bytes. Never loads a multi-gigabyte weight file."""
    with path.open("rb") as fh:
        return fh.read(size)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def git_blob_sha1(path: Path) -> str:
    size = path.stat().st_size
    digest = hashlib.sha1()
    digest.update(f"blob {size}\0".encode())
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def digest_files(root: Path, files: list[Path]) -> list[FileDigest]:
    out: list[FileDigest] = []
    for path in files:
        rel = path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name
        out.append(FileDigest(path=rel, sha256=sha256_file(path), size=path.stat().st_size))
    out.sort(key=lambda item: item.path)
    return out


def content_digest(files: list[FileDigest]) -> str:
    hasher = hashlib.sha256()
    for item in files:
        hasher.update(item.path.encode())
        hasher.update(b"\0")
        hasher.update(item.sha256.encode())
        hasher.update(b"\n")
    return hasher.hexdigest()


SCANNER_PACKAGES = ("gguf-radar", "picklescan")


def tool_versions() -> dict[str, str]:
    """Versions that can change a verdict: this checker plus the scanners."""
    from importlib.metadata import PackageNotFoundError, version

    from model_quarantine.version import __version__

    versions = {"model-quarantine": __version__}
    for name in SCANNER_PACKAGES:
        try:
            versions[name] = version(name)
        except PackageNotFoundError:
            versions[name] = "missing"
    return versions


def tool_fingerprint(versions: dict[str, str] | None = None) -> str:
    versions = versions or tool_versions()
    return ",".join(f"{name}={versions[name]}" for name in sorted(versions))


def cache_key(
    repo: str | None,
    revision: str | None,
    digest: str,
    base: str | None = None,
    trust_digest: str | None = None,
    tools: str | None = None,
) -> str:
    return (
        f"{repo or '-'}@{revision or '-'}#{digest}"
        f"#{base or '-'}#{trust_digest or '-'}#{tools or '-'}"
    )
