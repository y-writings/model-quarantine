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


def remote_base_spec(base: str | None) -> tuple[str, str | None] | None:
    """Return (repo, revision) when --base names a remote repository."""
    if not base:
        return None
    path = Path(base).expanduser()
    if path.exists():
        return None
    if base.count("/") != 1 or " " in base:
        return None
    if "@" in base:
        repo, rev = base.rsplit("@", 1)
        if repo and rev:
            return repo, rev
        return None
    return base, None


def local_base_digest(base: str | None) -> str | None:
    """Content digest of a local --base file or directory. Repo ids have no local digest."""
    if not base:
        return None
    path = Path(base).expanduser()
    try:
        if path.is_file():
            return sha256_file(path)
        if path.is_dir():
            hasher = hashlib.sha256()
            for child in sorted(p for p in path.rglob("*") if p.is_file()):
                rel = child.relative_to(path).as_posix()
                hasher.update(rel.encode())
                hasher.update(b"\0")
                hasher.update(sha256_file(child).encode())
                hasher.update(b"\n")
            return hasher.hexdigest()
    except OSError:
        return "unreadable"
    return None


def cache_key(
    repo: str | None,
    revision: str | None,
    digest: str,
    base: str | None = None,
    trust_digest: str | None = None,
    tools: str | None = None,
    base_digest: str | None = None,
) -> str:
    return (
        f"{repo or '-'}@{revision or '-'}#{digest}"
        f"#{base or '-'}#{base_digest or '-'}#{trust_digest or '-'}#{tools or '-'}"
    )
