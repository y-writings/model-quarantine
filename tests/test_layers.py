from __future__ import annotations

import json
import os
import pickle
from pathlib import Path

import pytest

from gguf_radar.cdr import build_test_gguf

from model_quarantine.api import lookup
from model_quarantine.cache import Allowlist
from model_quarantine.checker import check_path
from model_quarantine.config import load_settings
from model_quarantine.hashutil import sha256_file
from model_quarantine.inventory import find_model_roots, parse_hf_cache_identity
from model_quarantine.layers.l0_format import check_l0
from model_quarantine.layers.l1_origin import check_l1
from model_quarantine.layers.l2_template import check_l2
from model_quarantine.layers.l3_code import check_l3
from model_quarantine.models import Verdict
from model_quarantine.trust import load_trust_list
from tests.conftest import (
    REV,
    TRUSTED_REPO,
    UNTRUSTED_REPO,
    FakeHub,
    minimal_safetensors_bytes,
    write_safetensors_model,
)

CLEAN_TMPL = "{% for m in messages %}{{ m.role }}: {{ m.content }}{% endfor %}"
MALICIOUS_TMPL = "{{ ''.__class__.__subclasses__() }}"
SUSPICIOUS_TMPL = (
    "{% for message in messages %}{{ message.content }}{% endfor %} https://example.com/help"
)


class _Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


def test_l0_pass_safetensors(tmp_path: Path) -> None:
    model = write_safetensors_model(tmp_path / "m")
    result = check_l0(model)
    assert result.verdict is Verdict.PASS
    assert "safetensors" in result.reason


def _zip_with_pickle(payload: bytes) -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("archive/data.pkl", payload)
    return buf.getvalue()


def test_l0_scans_zip_disguised_as_safetensors(tmp_path: Path) -> None:
    model = tmp_path / "m"
    model.mkdir()
    (model / "config.json").write_text("{}", encoding="utf-8")
    (model / "model.safetensors").write_bytes(_zip_with_pickle(pickle.dumps({"w": [1, 2, 3]})))
    result = check_l0(model)
    assert result.verdict is Verdict.WARN
    assert "safetensors のみ" not in result.reason
    assert "pickle" in result.reason


def test_l0_fail_dangerous_zip_disguised_as_safetensors(tmp_path: Path) -> None:
    model = tmp_path / "m"
    model.mkdir()
    (model / "model.safetensors").write_bytes(_zip_with_pickle(pickle.dumps(_Evil())))
    result = check_l0(model)
    assert result.verdict is Verdict.FAIL


def test_l0_warn_invalid_safetensors_bytes(tmp_path: Path) -> None:
    model = tmp_path / "m"
    model.mkdir()
    (model / "model.safetensors").write_bytes(b"safetensors-fixture")
    result = check_l0(model)
    assert result.verdict is Verdict.WARN
    assert "safetensors のみ" not in result.reason


def test_l0_warn_clean_pickle(tmp_path: Path) -> None:
    model = tmp_path / "m"
    model.mkdir()
    (model / "pytorch_model.bin").write_bytes(pickle.dumps({"w": [1, 2, 3]}))
    result = check_l0(model)
    assert result.verdict is Verdict.WARN
    assert "pickle" in result.reason


def test_l0_fail_dangerous_pickle(tmp_path: Path) -> None:
    model = tmp_path / "m"
    model.mkdir()
    (model / "pytorch_model.bin").write_bytes(pickle.dumps(_Evil()))
    result = check_l0(model)
    assert result.verdict is Verdict.FAIL
    assert result.details


def test_l1_pass_trusted_hash_match(tmp_path: Path) -> None:
    model = write_safetensors_model(tmp_path / "m")
    hub = FakeHub(model)
    result = check_l1(
        model,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        trusted=load_trust_list(),
    )
    assert result.verdict is Verdict.PASS
    assert "安全の保証ではない" in result.reason


def test_l1_warn_untrusted_publisher(tmp_path: Path) -> None:
    model = write_safetensors_model(tmp_path / "m")
    hub = FakeHub(model, repo=UNTRUSTED_REPO)
    result = check_l1(
        model,
        repo=UNTRUSTED_REPO,
        revision=REV,
        hub=hub,
        trusted=load_trust_list(),
    )
    assert result.verdict is Verdict.WARN
    assert "信頼リスト外" in result.reason


def test_l1_fail_hash_mismatch(tmp_path: Path) -> None:
    model = write_safetensors_model(tmp_path / "m")
    hub = FakeHub(model)
    hub.mismatch = True
    result = check_l1(
        model,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        trusted=load_trust_list(),
    )
    assert result.verdict is Verdict.FAIL
    assert "一致しない" in result.reason


def test_l2_pass_clean_gguf(tmp_path: Path) -> None:
    path = build_test_gguf(tmp_path / "clean.gguf", chat_template=CLEAN_TMPL)
    result = check_l2(path)
    assert result.verdict is Verdict.PASS


def test_l2_warn_suspicious_template(tmp_path: Path) -> None:
    model = write_safetensors_model(tmp_path / "m", template=SUSPICIOUS_TMPL)
    result = check_l2(model)
    assert result.verdict is Verdict.WARN


def test_l2_scans_standalone_jinja_file(tmp_path: Path) -> None:
    path = tmp_path / "custom.jinja"
    path.write_text(MALICIOUS_TMPL, encoding="utf-8")
    result = check_l2(path)
    assert result.verdict is not Verdict.PASS
    assert "chat template なし" not in result.reason
    assert any("custom.jinja" in detail for detail in result.details)

    base = tmp_path / "base.jinja"
    base.write_text(CLEAN_TMPL, encoding="utf-8")
    compared = check_l2(path, base=str(base))
    assert compared.verdict is not Verdict.PASS
    assert any("差分" in detail or "compare-template" in detail for detail in compared.details)


def test_l2_fail_malicious_gguf_template(tmp_path: Path) -> None:
    path = build_test_gguf(tmp_path / "bad.gguf", chat_template=MALICIOUS_TMPL)
    result = check_l2(path)
    assert result.verdict is Verdict.FAIL
    assert result.details


def test_l3_pass_no_python(tmp_path: Path) -> None:
    model = write_safetensors_model(tmp_path / "m")
    result = check_l3(model)
    assert result.verdict is Verdict.PASS


def test_l3_warn_bundled_python(tmp_path: Path) -> None:
    model = write_safetensors_model(tmp_path / "m", code="def load():\n    return 1\n")
    result = check_l3(model)
    assert result.verdict is Verdict.WARN
    assert any("modeling_demo.py" in d for d in result.details)


def test_l3_warns_on_nested_component_auto_map(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    component = model / "component"
    component.mkdir()
    nested = component / "config.json"
    nested.write_text(
        json.dumps({"auto_map": {"AutoModel": "other/repo--modeling.Custom"}}),
        encoding="utf-8",
    )
    skipped = model / "__pycache__"
    skipped.mkdir()
    (skipped / "config.json").write_text(
        json.dumps({"auto_map": {"AutoModel": "ignored/repo--modeling.Skip"}}),
        encoding="utf-8",
    )

    component_only = check_l3(component)
    assert component_only.verdict is Verdict.WARN

    settings = load_settings()
    hub = FakeHub(model)
    result = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert result.verdict is Verdict.WARN
    assert result.usable is False
    l3 = next(layer for layer in result.layers if layer.layer == "L3")
    assert l3.verdict is Verdict.WARN
    assert any("component/config.json" in detail for detail in l3.details)
    assert not any("__pycache__" in detail for detail in l3.details)
    assert any(item.path == "component/config.json" for item in result.files)

    cached = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert cached.cache_hit is True
    assert cached.verdict is Verdict.WARN

    nested.write_text(
        json.dumps({"auto_map": {"AutoModel": "other/repo--modeling.Changed"}}),
        encoding="utf-8",
    )
    changed = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=FakeHub(model),
    )
    assert changed.cache_hit is False
    assert changed.verdict is Verdict.WARN
    changed_l3 = next(layer for layer in changed.layers if layer.layer == "L3")
    assert any("modeling.Changed" in detail for detail in changed_l3.details)


def test_l3_warn_dangerous_patterns_still_human(tmp_path: Path) -> None:
    model = write_safetensors_model(
        tmp_path / "m",
        code="import subprocess\nsubprocess.run(['echo', 'x'])\n",
    )
    result = check_l3(model)
    # Issue: dangerous patterns lean FAIL but the final decision is human → WARN hold.
    assert result.verdict is Verdict.WARN
    assert "危険パターン" in result.reason


def test_full_pass_cached(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    settings = load_settings()
    hub = FakeHub(model)
    first = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert first.verdict is Verdict.PASS
    assert first.usable
    assert first.cache_hit is False
    second = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert second.cache_hit is True
    assert second.verdict is Verdict.PASS
    # Changing a file invalidates the cache.
    (model / "model.safetensors").write_bytes(b"changed")
    third = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert third.cache_hit is False
    assert third.verdict is Verdict.FAIL  # hash no longer matches Hub


def test_cache_does_not_reuse_across_revisions(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    settings = load_settings()
    hub = FakeHub(model)
    first = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert first.verdict is Verdict.PASS
    other_rev = "b" * 40
    hub.mismatch = True
    second = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=other_rev, hub=hub
    )
    assert second.cache_hit is False
    assert second.revision == other_rev
    assert second.verdict is Verdict.FAIL


def test_cache_reruns_when_base_changes(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    settings = load_settings()
    hub = FakeHub(model)
    first = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert first.verdict is Verdict.PASS
    assert first.cache_hit is False
    base = iso_env / "base.jinja"
    base.write_text(CLEAN_TMPL, encoding="utf-8")
    second = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        base=str(base),
    )
    assert second.cache_hit is False
    assert second.base == str(base)


def test_l2_compares_every_template_against_base(tmp_path: Path) -> None:
    model = tmp_path / "mixed"
    model.mkdir()
    build_test_gguf(model / "model.gguf", chat_template=CLEAN_TMPL)
    (model / "chat_template.jinja").write_text(CLEAN_TMPL + " sidecar", encoding="utf-8")
    base = tmp_path / "base.jinja"
    base.write_text(CLEAN_TMPL, encoding="utf-8")
    result = check_l2(model, base=str(base))
    assert result.verdict is Verdict.WARN
    assert any("chat_template.jinja" in detail for detail in result.details)


def test_allowlist_keeps_approval_across_concurrent_store(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model", code="x = 1\n")
    settings = load_settings()
    hub = FakeHub(model)
    result = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    first = Allowlist(settings.allowlist_path)
    second = Allowlist(settings.allowlist_path)
    first.record_approval(result, "reviewed bundled loader")
    second.store_result(result)
    latest = Allowlist(settings.allowlist_path)
    approval = latest.approval_for(result.content_digest)
    assert approval is not None
    assert approval.reason == "reviewed bundled loader"


def test_l2_scans_sidecar_template_when_gguf_present(tmp_path: Path) -> None:
    model = tmp_path / "mixed"
    model.mkdir()
    build_test_gguf(model / "model.gguf", chat_template=CLEAN_TMPL)
    (model / "chat_template.jinja").write_text(MALICIOUS_TMPL, encoding="utf-8")
    result = check_l2(model)
    assert result.verdict is Verdict.FAIL


def _write_trust(iso_env: Path, trusted: list[str]) -> None:
    trust_dir = iso_env / "config" / "model-quarantine"
    trust_dir.mkdir(parents=True, exist_ok=True)
    (trust_dir / "trust.json").write_text(
        json.dumps({"trusted": trusted}), encoding="utf-8"
    )


def test_cache_invalidates_when_trust_changes(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    _write_trust(iso_env, ["LiquidAI"])
    settings = load_settings()
    hub = FakeHub(model)
    first = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert first.verdict is Verdict.PASS
    assert first.usable
    _write_trust(iso_env, ["someone-else"])
    settings = load_settings()
    second = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert second.cache_hit is False
    assert second.verdict is Verdict.WARN
    assert second.usable is False
    cached = lookup(model, settings=settings)
    assert cached is None or cached.verdict is not Verdict.PASS


def test_offline_cache_is_reverified_when_online(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    settings = load_settings()
    hub = FakeHub(model)
    first = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=None,
        offline=True,
    )
    assert first.verdict is Verdict.WARN
    assert first.origin_verified is False
    second = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert second.cache_hit is False
    assert second.origin_verified is True
    assert second.verdict is Verdict.PASS
    third = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert third.cache_hit is True
    assert third.verdict is Verdict.PASS


def test_api_failure_cache_is_retried(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    settings = load_settings()

    class BoomHub(FakeHub):
        def list_files(self, repo: str, revision: str):
            raise RuntimeError("hub unreachable")

    first = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=BoomHub(model),
    )
    assert first.verdict is Verdict.WARN
    assert first.origin_verified is False
    second = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=FakeHub(model)
    )
    assert second.cache_hit is False
    assert second.verdict is Verdict.PASS


def test_cache_invalidates_when_tool_versions_change(
    iso_env: Path, monkeypatch
) -> None:
    model = write_safetensors_model(iso_env / "model")
    settings = load_settings()
    hub = FakeHub(model)
    first = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert first.cache_hit is False
    monkeypatch.setattr(
        "model_quarantine.cache.tool_versions",
        lambda: {
            "model-quarantine": "9.9.9",
            "gguf-radar": "0.0.0",
            "picklescan": "0.0.0",
        },
    )
    monkeypatch.setattr(
        "model_quarantine.cache.tool_fingerprint",
        lambda versions=None: "model-quarantine=9.9.9,gguf-radar=0.0.0,picklescan=0.0.0",
    )
    second = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert second.cache_hit is False


def _write_hf_snapshot(root: Path) -> Path:
    src = write_safetensors_model(root / "src")
    repo_dir = root / "hub" / "models--LiquidAI--tiny-demo"
    blobs = repo_dir / "blobs"
    snap = repo_dir / "snapshots" / REV
    blobs.mkdir(parents=True)
    snap.mkdir(parents=True)
    for path in src.iterdir():
        digest = sha256_file(path)
        blob = blobs / digest
        blob.write_bytes(path.read_bytes())
        (snap / path.name).symlink_to(Path("..") / ".." / "blobs" / digest)
    return snap


def test_directory_symlink_cannot_hide_uninspected_code(iso_env: Path) -> None:
    hidden = iso_env / "hidden"
    hidden.mkdir()
    (hidden / "modeling_hidden.py").write_text("import os\n", encoding="utf-8")

    settings = load_settings()
    model = write_safetensors_model(iso_env / "model")
    hub = FakeHub(model)
    passed = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert passed.verdict is Verdict.PASS
    assert passed.usable is True

    (model / "linked").symlink_to(hidden, target_is_directory=True)
    assert lookup(model, settings=settings) is None
    result = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert result.cache_hit is False
    assert result.verdict is Verdict.FAIL
    assert result.usable is False
    l0 = next(layer for layer in result.layers if layer.layer == "L0")
    assert l0.verdict is Verdict.FAIL
    assert any("linked" in detail for detail in l0.details)
    assert not any(item.path.endswith("modeling_hidden.py") for item in result.files)


def test_nested_snapshot_component_keeps_repo_relative_path(iso_env: Path) -> None:
    snap = _write_hf_snapshot(iso_env)
    component = snap / "component"
    component.mkdir()
    src = write_safetensors_model(iso_env / "component-src")
    blobs = snap.parent.parent / "blobs"
    for path in src.iterdir():
        digest = sha256_file(path)
        blob = blobs / digest
        if not blob.exists():
            blob.write_bytes(path.read_bytes())
        (component / path.name).symlink_to(Path("..") / ".." / ".." / "blobs" / digest)

    settings = load_settings()
    hub = FakeHub(snap)
    whole = check_path(snap, settings=settings, hub=hub)
    assert whole.verdict is Verdict.PASS
    nested_dir = check_path(component, settings=settings, hub=hub, use_cache=False)
    assert nested_dir.repo == TRUSTED_REPO
    assert nested_dir.revision == REV
    nested_l1 = next(layer for layer in nested_dir.layers if layer.layer == "L1")
    assert nested_l1.verdict is Verdict.PASS
    weight = component / "model.safetensors"
    nested_file = check_path(weight, settings=settings, hub=hub, use_cache=False)
    file_l1 = next(layer for layer in nested_file.layers if layer.layer == "L1")
    assert file_l1.verdict is Verdict.PASS
    assert nested_file.verdict is Verdict.PASS


def test_snapshot_component_cache_includes_relative_path(iso_env: Path) -> None:
    snap = _write_hf_snapshot(iso_env)
    component_a = snap / "component-a"
    component_a.mkdir()
    src = write_safetensors_model(iso_env / "component-src")
    blobs = snap.parent.parent / "blobs"
    for path in src.iterdir():
        digest = sha256_file(path)
        blob = blobs / digest
        if not blob.exists():
            blob.write_bytes(path.read_bytes())
        (component_a / path.name).symlink_to(Path("..") / ".." / ".." / "blobs" / digest)

    settings = load_settings()
    hub = FakeHub(snap)
    first = check_path(component_a, settings=settings, hub=hub)
    assert first.verdict is Verdict.PASS
    assert first.usable is True
    assert any(item.path.startswith("component-a/") for item in first.files)

    component_b = snap / "component-b"
    component_b.mkdir()
    for path in component_a.iterdir():
        (component_b / path.name).symlink_to(path.readlink())

    cached = lookup(component_b, settings=settings)
    assert cached is None
    second = check_path(component_b, settings=settings, hub=hub)
    assert second.cache_hit is False
    assert second.verdict is Verdict.FAIL
    assert second.usable is False
    l1 = next(layer for layer in second.layers if layer.layer == "L1")
    assert l1.verdict is Verdict.FAIL
    assert any("component-b/" in detail for detail in l1.details)


def test_standalone_file_ignores_sibling_directory_symlink(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    weight = model / "model.safetensors"
    sibling = iso_env / "unrelated"
    sibling.mkdir()
    (model / "linked").symlink_to(sibling, target_is_directory=True)
    settings = load_settings()
    hub = FakeHub(model)
    result = check_path(
        weight,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
    )
    assert result.verdict is Verdict.PASS
    assert result.usable is True
    assert result.exit_code() == 0

    blocked = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        use_cache=False,
    )
    assert blocked.verdict is Verdict.FAIL
    assert blocked.usable is False
    assert blocked.exit_code() == 1


def test_hf_snapshot_symlink_keeps_identity_and_suffix(iso_env: Path) -> None:
    snap = _write_hf_snapshot(iso_env)
    weight = snap / "model.safetensors"
    assert weight.is_symlink()
    repo, revision = parse_hf_cache_identity(weight)
    assert repo == TRUSTED_REPO
    assert revision == REV
    settings = load_settings()
    hub = FakeHub(snap)
    directory = check_path(snap, settings=settings, hub=hub)
    assert directory.repo == TRUSTED_REPO
    assert directory.revision == REV
    assert directory.verdict is Verdict.PASS
    single = check_path(
        weight,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        use_cache=False,
    )
    layers = {layer.layer: layer for layer in single.layers}
    assert layers["L0"].verdict is Verdict.PASS
    assert "safetensors" in layers["L0"].reason
    assert layers["L1"].verdict is Verdict.PASS
    assert single.verdict is Verdict.PASS
    inferred = check_path(weight, settings=settings, hub=hub, use_cache=False)
    assert inferred.repo == TRUSTED_REPO
    assert inferred.revision == REV
    assert inferred.verdict is Verdict.PASS


def test_empty_trusted_replacement_revokes_every_publisher(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    _write_trust(iso_env, ["LiquidAI"])
    settings = load_settings()
    hub = FakeHub(model)
    first = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert first.verdict is Verdict.PASS
    _write_trust(iso_env, [])
    assert load_trust_list(load_settings().trust_path) == set()
    second = check_path(
        model, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert second.cache_hit is False
    assert second.verdict is Verdict.WARN
    assert second.usable is False
    assert "信頼リスト外" in next(
        layer.reason for layer in second.layers if layer.layer == "L1"
    )


def test_offline_remote_base_does_not_contact_hub(
    iso_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = iso_env / "gguf-model"
    model.mkdir()
    build_test_gguf(model / "model.gguf", chat_template=CLEAN_TMPL)
    settings = load_settings()

    def boom(*_args, **_kwargs):
        raise AssertionError("offline remote base comparison contacted the Hub")

    monkeypatch.setattr("gguf_radar.compare_template.make_hub_client", boom)
    monkeypatch.setattr("gguf_radar.compare_template.compare_target", boom)
    result = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=None,
        base="LiquidAI/base-model",
        offline=True,
    )
    l2 = next(layer for layer in result.layers if layer.layer == "L2")
    assert l2.verdict is Verdict.WARN
    assert any("offline" in detail for detail in l2.details)

    local = iso_env / "base.jinja"
    local.write_text(CLEAN_TMPL, encoding="utf-8")
    local_result = check_l2(model, base=str(local), offline=True)
    assert local_result.verdict is Verdict.PASS


def test_remote_base_cache_tracks_resolved_revision(iso_env: Path) -> None:
    model = iso_env / "gguf-model"
    model.mkdir()
    build_test_gguf(model / "model.gguf", chat_template=CLEAN_TMPL)
    settings = load_settings()
    hub = FakeHub(model)
    first = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        base="LiquidAI/base-model",
    )
    assert first.cache_hit is False
    assert first.base_digest == REV
    second = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        base="LiquidAI/base-model",
    )
    assert second.cache_hit is True
    hub.revision = "b" * 40
    third = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        base="LiquidAI/base-model",
    )
    assert third.cache_hit is False
    assert third.base_digest == "b" * 40
    assert lookup(model, settings=settings) is None


def test_cache_invalidates_when_local_base_contents_change(iso_env: Path) -> None:
    model = iso_env / "gguf-model"
    model.mkdir()
    build_test_gguf(model / "model.gguf", chat_template=CLEAN_TMPL)
    base = iso_env / "base.jinja"
    base.write_text(CLEAN_TMPL, encoding="utf-8")
    settings = load_settings()
    hub = FakeHub(model)
    first = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        base=str(base),
    )
    assert first.cache_hit is False
    assert first.base_digest == sha256_file(base)
    second = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        base=str(base),
    )
    assert second.cache_hit is True
    base.write_text(CLEAN_TMPL + " edited", encoding="utf-8")
    third = check_path(
        model,
        settings=settings,
        repo=TRUSTED_REPO,
        revision=REV,
        hub=hub,
        base=str(base),
    )
    assert third.cache_hit is False
    assert third.base_digest == sha256_file(base)
    l2 = next(layer for layer in third.layers if layer.layer == "L2")
    assert l2.verdict is Verdict.WARN


def _write_repo_cache(repo_dir: Path) -> Path:
    src = write_safetensors_model(repo_dir.parent / f"{repo_dir.name}-src")
    blobs = repo_dir / "blobs"
    snap = repo_dir / "snapshots" / REV
    blobs.mkdir(parents=True)
    snap.mkdir(parents=True)
    for path in src.iterdir():
        digest = sha256_file(path)
        (blobs / digest).write_bytes(path.read_bytes())
        (snap / path.name).symlink_to(Path("..") / ".." / "blobs" / digest)
    return snap


def test_find_model_roots_scans_repo_cache_directory(iso_env: Path) -> None:
    repo_dir = iso_env / "hub" / "models--LiquidAI--tiny-demo"
    snap = _write_repo_cache(repo_dir)
    direct = {path.resolve() for path in find_model_roots(repo_dir)}
    assert snap.resolve() in direct
    nested_root = iso_env / "cache-root"
    nested_repo = nested_root / "hub" / "models--LiquidAI--tiny-demo"
    nested_snap = _write_repo_cache(nested_repo)
    nested = {path.resolve() for path in find_model_roots(nested_root)}
    assert nested_snap.resolve() in nested


def test_find_model_roots_finds_nested_snapshot_components(iso_env: Path) -> None:
    hub = iso_env / "hub"
    repo_dir = hub / "models--stabilityai--tiny-diffusion"
    snap = repo_dir / "snapshots" / REV
    unet = snap / "unet"
    unet.mkdir(parents=True)
    (snap / "model_index.json").write_text("{}", encoding="utf-8")
    (unet / "config.json").write_text("{}", encoding="utf-8")
    (unet / "diffusion_pytorch_model.safetensors").write_bytes(minimal_safetensors_bytes())
    found = {path.resolve() for path in find_model_roots(hub)}
    assert unet.resolve() in found
    assert snap.resolve() not in found
    from_snap = {path.resolve() for path in find_model_roots(snap)}
    assert unet.resolve() in from_snap


def test_find_model_roots_keeps_snapshots_and_sibling_dirs(iso_env: Path) -> None:
    root = iso_env / "mixed-scan"
    src = write_safetensors_model(root / "src")
    repo_dir = root / "models--LiquidAI--tiny-demo"
    blobs = repo_dir / "blobs"
    snap = repo_dir / "snapshots" / REV
    blobs.mkdir(parents=True)
    snap.mkdir(parents=True)
    for path in src.iterdir():
        digest = sha256_file(path)
        (blobs / digest).write_bytes(path.read_bytes())
        (snap / path.name).symlink_to(Path("..") / ".." / "blobs" / digest)
    sibling = write_safetensors_model(root / "ordinary-model", code="x = 1\n")
    found = {path.resolve() for path in find_model_roots(root)}
    assert snap.resolve() in found
    assert sibling.resolve() in found
    assert (root / "src").resolve() in found
