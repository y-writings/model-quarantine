from __future__ import annotations

from pathlib import Path

import pytest

from model_quarantine.api import check, ensure_verified, lookup
from model_quarantine.cache import Allowlist
from model_quarantine.checker import check_path
from model_quarantine.config import load_settings
from model_quarantine.errors import UnverifiedModelError
from model_quarantine.models import CheckResult, Verdict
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


def test_api_check_resolves_missing_and_branch_revisions(
    iso_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = write_safetensors_model(iso_env / "model")
    hub = FakeHub(model)
    monkeypatch.setattr("model_quarantine.api.LiveHubClient", lambda token=None: hub)
    settings = load_settings()
    missing = check(model, repo=TRUSTED_REPO, settings=settings)
    assert missing.revision == REV
    assert missing.verdict is Verdict.PASS
    branched = check(model, repo=TRUSTED_REPO, revision="main", settings=settings)
    assert branched.revision == REV
    assert branched.verdict is Verdict.PASS


def test_lookup_accepts_offline_approval(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model", code="x = 1\n")
    settings = load_settings()
    result = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=None,
        offline=True,
    )
    assert result.usable is False
    assert result.origin_verified is False
    Allowlist(settings.allowlist_path).record_approval(result, "reviewed bundled loader")
    cached = lookup(model, settings=settings)
    assert cached is not None
    assert cached.approved is True
    assert cached.usable is True
    verified = ensure_verified(model, settings=settings, inspect_if_missing=False)
    assert verified.usable is True
    assert verified.approval is not None
    assert verified.approval.reason == "reviewed bundled loader"


def test_directory_symlink_blocks_prior_approval(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model", code="x = 1\n")
    settings = load_settings()
    hub = FakeHub(model)
    result = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert result.verdict is Verdict.WARN
    Allowlist(settings.allowlist_path).record_approval(result, "reviewed bundled loader")
    approved = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert approved.usable is True

    hidden = iso_env / "hidden"
    hidden.mkdir()
    (hidden / "modeling_hidden.py").write_text("x = 1\n", encoding="utf-8")
    (model / "linked").symlink_to(hidden, target_is_directory=True)

    rechecked = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert rechecked.verdict is Verdict.FAIL
    assert rechecked.usable is False
    with pytest.raises(UnverifiedModelError):
        ensure_verified(model, settings=settings)


def test_exit_code_is_nonzero_when_not_usable() -> None:
    result = CheckResult(
        path="model.safetensors",
        repo=None,
        revision=None,
        verdict=Verdict.PASS,
        layers=[],
        files=[],
        content_digest="",
        usable=False,
    )
    assert result.exit_code() != 0


def test_ensure_verified_warn_raises(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model", code="x=1\n")
    settings = load_settings()
    with pytest.raises(UnverifiedModelError):
        ensure_verified(model, settings=settings)
