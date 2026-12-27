from __future__ import annotations

from pathlib import Path

import pytest

from model_quarantine.api import ensure_verified, lookup
from model_quarantine.checker import check_path
from model_quarantine.config import load_settings
from model_quarantine.errors import UnverifiedModelError
from tests.conftest import REV, TRUSTED_REPO, FakeHub, write_safetensors_model


def test_ensure_verified_pass(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    settings = load_settings()
    hub = FakeHub(model)
    result = check_path(model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub)
    assert result.usable
    cached = lookup(model, settings=settings)
    # lookup uses HF cache identity; local fixture path has no repo, so cache key differs.
    # ensure_verified re-checks when lookup misses.
    verified = ensure_verified(model, settings=settings)
    assert verified.usable
    assert verified.cache_hit is True


def test_ensure_verified_warn_raises(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model", code="x=1\n")
    settings = load_settings()
    with pytest.raises(UnverifiedModelError):
        ensure_verified(model, settings=settings)
