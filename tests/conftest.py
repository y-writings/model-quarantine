from __future__ import annotations

import json
from pathlib import Path

import pytest

from model_quarantine.hashutil import git_blob_sha1, sha256_file
from model_quarantine.hub import RemoteFile


REV = "a" * 40
TRUSTED_REPO = "LiquidAI/tiny-demo"
UNTRUSTED_REPO = "random-user/tiny-demo"


class FakeHub:
    def __init__(self, root: Path, repo: str = TRUSTED_REPO, revision: str = REV) -> None:
        self.root = root
        self.repo = repo
        self.revision = revision
        self.mismatch = False
        self._snapshot = self._capture()

    def _capture(self) -> list[RemoteFile]:
        files: list[RemoteFile] = []
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.name == ".mq-meta.json":
                continue
            rel = path.relative_to(self.root).as_posix()
            files.append(
                RemoteFile(
                    path=rel,
                    size=path.stat().st_size,
                    blob_id=git_blob_sha1(path),
                    sha256=sha256_file(path),
                )
            )
        return files

    def resolve_revision(self, repo: str, revision: str | None) -> str:
        return self.revision

    def list_files(self, repo: str, revision: str) -> list[RemoteFile]:
        files = []
        for item in self._snapshot:
            sha = "0" * 64 if self.mismatch else item.sha256
            files.append(
                RemoteFile(
                    path=item.path,
                    size=item.size,
                    blob_id=item.blob_id,
                    sha256=sha,
                )
            )
        return files

    def model_card(self, repo: str, revision: str) -> dict:
        return {}

    def download(self, repo: str, revision: str, dest: Path) -> None:
        dest.mkdir(parents=True, exist_ok=True)
        for path in self.root.rglob("*"):
            if path.is_file():
                target = dest / path.relative_to(self.root)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(path.read_bytes())


@pytest.fixture
def iso_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("MQ_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("MQ_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("MQ_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    return tmp_path


def minimal_safetensors_bytes() -> bytes:
    header = json.dumps(
        {"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}},
        separators=(",", ":"),
    ).encode()
    return len(header).to_bytes(8, "little") + header + b"\x00\x00\x00\x00"


def write_safetensors_model(root: Path, *, template: str | None = None, code: str | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "config.json").write_text(json.dumps({"model_type": "demo"}), encoding="utf-8")
    (root / "model.safetensors").write_bytes(minimal_safetensors_bytes())
    if template is not None:
        (root / "chat_template.jinja").write_text(template, encoding="utf-8")
    if code is not None:
        (root / "modeling_demo.py").write_text(code, encoding="utf-8")
    return root
