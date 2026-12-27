"""XDG paths and runtime configuration."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from model_quarantine.names import ENV_PREFIX, PACKAGE_NAME


def _env(name: str) -> str | None:
    value = os.environ.get(f"{ENV_PREFIX}_{name}")
    if value:
        return value
    return None


def _xdg(env_name: str, default: Path) -> Path:
    raw = os.environ.get(env_name)
    return Path(raw).expanduser() if raw else default


@dataclass
class Settings:
    cache_home: Path
    state_home: Path
    config_home: Path
    quarantine_dir: Path
    allowlist_path: Path
    trust_path: Path | None
    dest_dir: Path | None
    hf_token: str | None

    @property
    def config_dir(self) -> Path:
        return self.config_home / PACKAGE_NAME


def load_settings(
    *,
    quarantine_dir: Path | None = None,
    allowlist_path: Path | None = None,
    dest_dir: Path | None = None,
) -> Settings:
    home = Path.home()
    cache_home = Path(_env("CACHE_HOME") or _xdg("XDG_CACHE_HOME", home / ".cache"))
    state_home = Path(_env("STATE_HOME") or _xdg("XDG_STATE_HOME", home / ".local" / "state"))
    config_home = Path(_env("CONFIG_HOME") or _xdg("XDG_CONFIG_HOME", home / ".config"))

    q = quarantine_dir or (
        Path(_env("QUARANTINE_DIR")).expanduser()
        if _env("QUARANTINE_DIR")
        else cache_home / PACKAGE_NAME / "quarantine"
    )
    allow = allowlist_path or (
        Path(_env("ALLOWLIST")).expanduser()
        if _env("ALLOWLIST")
        else state_home / PACKAGE_NAME / "allowlist.json"
    )
    dest = dest_dir
    if dest is None and _env("DEST_DIR"):
        dest = Path(_env("DEST_DIR")).expanduser()

    trust_override = _env("TRUST_FILE")
    trust_path = Path(trust_override).expanduser() if trust_override else None
    default_trust = config_home / PACKAGE_NAME / "trust.json"
    if trust_path is None and default_trust.is_file():
        trust_path = default_trust

    token = os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")
    return Settings(
        cache_home=cache_home,
        state_home=state_home,
        config_home=config_home,
        quarantine_dir=q,
        allowlist_path=allow,
        trust_path=trust_path,
        dest_dir=dest,
        hf_token=token,
    )


def read_json(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data
