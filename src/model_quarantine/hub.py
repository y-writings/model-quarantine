"""Hugging Face Hub access. Tests inject a fake client."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from model_quarantine.errors import ModelQuarantineError


@dataclass
class RemoteFile:
    path: str
    size: int
    blob_id: str
    sha256: str | None  # LFS oid when present


class HubClient(Protocol):
    def resolve_revision(self, repo: str, revision: str | None) -> str: ...

    def list_files(self, repo: str, revision: str) -> list[RemoteFile]: ...

    def model_card(self, repo: str, revision: str) -> dict: ...

    def download(self, repo: str, revision: str, dest: Path) -> None: ...


class LiveHubClient:
    def __init__(self, token: str | None = None) -> None:
        self.token = token

    def resolve_revision(self, repo: str, revision: str | None) -> str:
        from huggingface_hub import HfApi

        api = HfApi(token=self.token)
        info = api.model_info(repo, revision=revision or "main")
        sha = getattr(info, "sha", None)
        if not sha:
            raise ModelQuarantineError(f"could not resolve revision for {repo}")
        return str(sha)

    def list_files(self, repo: str, revision: str) -> list[RemoteFile]:
        from huggingface_hub import HfApi
        from huggingface_hub.hf_api import RepoFile

        api = HfApi(token=self.token)
        files: list[RemoteFile] = []
        for item in api.list_repo_tree(repo, revision=revision, recursive=True):
            if not isinstance(item, RepoFile):
                continue
            sha256 = item.lfs.sha256 if item.lfs is not None else None
            files.append(
                RemoteFile(
                    path=item.path,
                    size=item.size,
                    blob_id=item.blob_id,
                    sha256=sha256,
                )
            )
        return files

    def model_card(self, repo: str, revision: str) -> dict:
        from huggingface_hub import HfApi

        api = HfApi(token=self.token)
        info = api.model_info(repo, revision=revision)
        card = getattr(info, "card_data", None) or getattr(info, "cardData", None)
        if card is None:
            return {}
        if hasattr(card, "to_dict"):
            return dict(card.to_dict())
        if isinstance(card, dict):
            return card
        return {}

    def download(self, repo: str, revision: str, dest: Path) -> None:
        from huggingface_hub import snapshot_download

        dest.mkdir(parents=True, exist_ok=True)
        snapshot_download(
            repo_id=repo,
            revision=revision,
            local_dir=str(dest),
            token=self.token,
        )


def parse_repo_rev(spec: str) -> tuple[str, str | None]:
    """Parse `org/name` or `org/name@rev`."""
    if spec.count("/") != 1:
        raise ModelQuarantineError(f"expected org/name or org/name@rev, got {spec!r}")
    if "@" in spec:
        repo, rev = spec.rsplit("@", 1)
        if not repo or not rev:
            raise ModelQuarantineError(f"invalid repo spec {spec!r}")
        return repo, rev
    return spec, None


def looks_like_repo_spec(spec: str) -> bool:
    if spec.startswith((".", "/", "~")):
        return False
    path = Path(spec)
    if path.exists():
        return False
    return spec.count("/") == 1 and " " not in spec
