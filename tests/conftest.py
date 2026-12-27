from __future__ import annotations

import json
from pathlib import Path

import pytest

from model_quarantine.hashutil import git_blob_sha1, sha256_file
from model_quarantine.models import InventoryFile

REV = "a" * 40
TRUSTED_REPO = "LiquidAI/tiny-demo"
UNTRUSTED_REPO = "random-user/tiny-demo"
CLEAN_TMPL = "{% for m in messages %}{{ m.role }}: {{ m.content }}{% endfor %}"
MALICIOUS_TMPL = "{{ ''.__class__.__mro__[1].__subclasses__() }}"


def minimal_safetensors_bytes() -> bytes:
    header = json.dumps(
        {"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}},
        separators=(",", ":"),
    ).encode()
    return len(header).to_bytes(8, "little") + header + b"\x00\x00\x00\x00"


class FakeHub:
    def __init__(self, files: dict[str, bytes], *, revision: str = REV) -> None:
        self.files = dict(files)
        self.revision = revision
        self.resolved: list[tuple[str, str | None]] = []
        self.downloads: list[str] = []
        self.lfs_paths: set[str] = set()
        self.oid_override: dict[str, str] = {}
        self.extra_download: dict[str, bytes] = {}
        self.symlink_download: str | None = None
        self.skip_download: set[str] = set()
        self.escape_path: str | None = None

    def resolve_revision(self, repo: str, revision: str | None) -> str:
        self.resolved.append((repo, revision))
        return self.revision

    def list_files(self, repo: str, revision: str) -> list[InventoryFile]:
        items: list[InventoryFile] = []
        paths = dict(self.files)
        if self.escape_path:
            paths[self.escape_path] = b"escape"
        for path, data in sorted(paths.items()):
            blob = git_blob_sha1_bytes(data)
            sha = sha256_bytes(data)
            if path in self.oid_override:
                sha = self.oid_override[path]
            lfs = sha if path in self.lfs_paths or path.endswith(".safetensors") else None
            items.append(
                InventoryFile(
                    path=path,
                    size=len(data),
                    blob_id=blob,
                    lfs_oid=lfs if path in self.lfs_paths or path.endswith((".safetensors", ".gguf")) else None,
                )
            )
        return items

    def download_file(self, repo: str, revision: str, filename: str, dest: Path) -> None:
        self.downloads.append(filename)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if filename in self.skip_download:
            return
        if self.symlink_download == filename:
            dest.symlink_to(dest.parent / "config.json")
            return
        dest.write_bytes(self.files[filename])
        for extra, data in self.extra_download.items():
            (dest.parent / extra).write_bytes(data)


def sha256_bytes(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def git_blob_sha1_bytes(data: bytes) -> str:
    import hashlib

    digest = hashlib.sha1()
    digest.update(f"blob {len(data)}\0".encode())
    digest.update(data)
    return digest.hexdigest()


def default_files(**extra: bytes) -> dict[str, bytes]:
    files = {
        "config.json": json.dumps({"model_type": "demo"}).encode(),
        "model.safetensors": minimal_safetensors_bytes(),
    }
    files.update(extra)
    return files


@pytest.fixture
def iso_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("MQ_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("MQ_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("MQ_QUARANTINE_DIR", str(tmp_path / "quarantine"))
    return tmp_path
