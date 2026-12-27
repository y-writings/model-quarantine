"""Quarantine and trust-list locations."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from model_quarantine.names import ENV_PREFIX, PACKAGE_NAME


def _env(name: str) -> str | None:
    value = os.environ.get(f"{ENV_PREFIX}_{name}")
    return value or None


@dataclass
class Settings:
    quarantine_dir: Path
    trust_path: Path | None
    hf_token: str | None


def load_settings(*, quarantine_dir: Path | None = None) -> Settings:
    home = Path.home()
    cache_home = Path(
        _env("CACHE_HOME") or os.environ.get("XDG_CACHE_HOME") or (home / ".cache")
    ).expanduser()
    config_home = Path(
        _env("CONFIG_HOME") or os.environ.get("XDG_CONFIG_HOME") or (home / ".config")
    ).expanduser()
    q = quarantine_dir
    if q is None and _env("QUARANTINE_DIR"):
        q = Path(_env("QUARANTINE_DIR")).expanduser()
    if q is None:
        q = cache_home / PACKAGE_NAME / "quarantine"
    trust = None
    if _env("TRUST_FILE"):
        trust = Path(_env("TRUST_FILE")).expanduser()
    else:
        default_trust = config_home / PACKAGE_NAME / "trust.json"
        if default_trust.is_file():
            trust = default_trust
    token = os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")
    return Settings(quarantine_dir=q, trust_path=trust, hf_token=token)
