"""Publisher trust list. Membership is origin classification, not safety."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path


def load_trust_list(override: Path | None = None) -> set[str]:
    raw = resources.files("model_quarantine").joinpath("data/trust.json").read_text(encoding="utf-8")
    data = json.loads(raw)
    trusted = {str(item) for item in (data.get("publishers") or [])}
    trusted.update(str(item) for item in (data.get("converters") or []))
    if override is not None and override.is_file():
        extra = json.loads(override.read_text(encoding="utf-8"))
        if not isinstance(extra, dict):
            raise ValueError(f"{override} must contain a JSON object")
        if "trusted" in extra:
            return {str(item) for item in (extra.get("trusted") or [])}
        trusted.update(str(item) for item in (extra.get("publishers") or []))
        trusted.update(str(item) for item in (extra.get("converters") or []))
    return trusted


def publisher_of(repo: str) -> str:
    return repo.split("/", 1)[0]


def is_trusted(repo: str, trusted: set[str]) -> bool:
    return publisher_of(repo) in trusted
