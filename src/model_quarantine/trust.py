"""Publisher trust list. Membership is about origin, not model safety."""

from __future__ import annotations

import hashlib
import json
from importlib import resources
from pathlib import Path

from model_quarantine.config import read_json


def _bundled() -> dict:
    raw = resources.files("model_quarantine").joinpath("data/trust.json").read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("bundled trust.json must be an object")
    return data


def load_trust_list(override: Path | None = None) -> set[str]:
    data = _bundled()
    publishers = set(data.get("publishers") or [])
    converters = set(data.get("converters") or [])
    if override is not None and override.is_file():
        extra = read_json(override)
        publishers.update(extra.get("publishers") or [])
        converters.update(extra.get("converters") or [])
        # Allow a full replacement list under "trusted", including an empty list.
        if "trusted" in extra:
            return {str(item) for item in (extra.get("trusted") or [])}
    return {str(item) for item in publishers | converters}


def publisher_of(repo: str | None) -> str | None:
    if not repo or "/" not in repo:
        return repo
    return repo.split("/", 1)[0]


def is_trusted(repo: str | None, trusted: set[str]) -> bool:
    pub = publisher_of(repo)
    return bool(pub) and pub in trusted


def trust_digest(trusted: set[str]) -> str:
    """Stable fingerprint of the effective publisher policy."""
    payload = "\n".join(sorted(trusted))
    return hashlib.sha256(payload.encode()).hexdigest()
