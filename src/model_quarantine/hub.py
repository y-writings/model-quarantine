"""Hugging Face Hub access. Tests inject a fake client."""

from __future__ import annotations

import re
import shutil
import tempfile
from pathlib import Path
from typing import Protocol

from model_quarantine.errors import ModelQuarantineError
from model_quarantine.models import InventoryFile

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[^/\s]+/[^/\s]+$")


class HubClient(Protocol):
    def resolve_revision(self, repo: str, revision: str | None) -> str: ...

    def list_files(self, repo: str, revision: str) -> list[InventoryFile]: ...

    def download_file(self, repo: str, revision: str, filename: str, dest: Path) -> None: ...


def parse_pull_target(spec: str) -> tuple[str, str | None]:
    """Accept `org/name` or `org/name@<40-char sha>`. Reject local paths."""
    if spec.startswith((".", "/", "~")) or Path(spec).exists():
        raise ModelQuarantineError(f"local path inputs are not accepted: {spec}")
    if "@" in spec:
        repo, rev = spec.rsplit("@", 1)
        rev = rev.lower()
        if not COMMIT_RE.fullmatch(rev):
            raise ModelQuarantineError(
                f"revision must be a full 40-character commit sha, got {rev!r}"
            )
    else:
        repo, rev = spec, None
    if not REPO_RE.fullmatch(repo):
        raise ModelQuarantineError(f"expected org/name or org/name@<sha>, got {spec!r}")
    return repo, rev


def normalize_revision(sha: str) -> str:
    value = sha.lower()
    if not COMMIT_RE.fullmatch(value):
        raise ModelQuarantineError(f"HF did not return a full commit sha: {sha!r}")
    return value


class LiveHubClient:
    def __init__(self, token: str | None = None) -> None:
        self.token = token

    def resolve_revision(self, repo: str, revision: str | None) -> str:
        from huggingface_hub import HfApi

        info = HfApi(token=self.token).model_info(repo, revision=revision or "main")
        sha = getattr(info, "sha", None)
        if not sha:
            raise ModelQuarantineError(f"could not resolve revision for {repo}")
        return normalize_revision(str(sha))

    def list_files(self, repo: str, revision: str) -> list[InventoryFile]:
        from huggingface_hub import HfApi
        from huggingface_hub.hf_api import RepoFile

        files: list[InventoryFile] = []
        for item in HfApi(token=self.token).list_repo_tree(
            repo, revision=revision, recursive=True
        ):
            if not isinstance(item, RepoFile):
                continue
            lfs_oid = None
            if item.lfs is not None:
                lfs_oid = getattr(item.lfs, "sha256", None) or getattr(item.lfs, "oid", None)
            files.append(
                InventoryFile(
                    path=item.path,
                    size=int(item.size),
                    blob_id=str(item.blob_id),
                    lfs_oid=str(lfs_oid) if lfs_oid else None,
                )
            )
        files.sort(key=lambda item: item.path)
        return files

    def download_file(self, repo: str, revision: str, filename: str, dest: Path) -> None:
        from huggingface_hub import hf_hub_download

        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="mq-dl-") as tmp:
            downloaded = Path(
                hf_hub_download(
                    repo_id=repo,
                    filename=filename,
                    revision=revision,
                    local_dir=tmp,
                    token=self.token,
                )
            )
            if not downloaded.is_file():
                raise ModelQuarantineError(f"download did not produce a file: {filename}")
            shutil.copyfile(downloaded, dest, follow_symlinks=True)
