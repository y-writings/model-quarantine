from __future__ import annotations

import os
import pickle
from pathlib import Path

from gguf_radar.cdr import build_test_gguf

from model_quarantine.checker import check_path
from model_quarantine.config import load_settings
from model_quarantine.layers.l0_format import check_l0
from model_quarantine.layers.l1_origin import check_l1
from model_quarantine.layers.l2_template import check_l2
from model_quarantine.layers.l3_code import check_l3
from model_quarantine.models import Verdict
from model_quarantine.trust import load_trust_list
from tests.conftest import REV, TRUSTED_REPO, UNTRUSTED_REPO, FakeHub, write_safetensors_model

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


def test_l2_scans_sidecar_template_when_gguf_present(tmp_path: Path) -> None:
    model = tmp_path / "mixed"
    model.mkdir()
    build_test_gguf(model / "model.gguf", chat_template=CLEAN_TMPL)
    (model / "chat_template.jinja").write_text(MALICIOUS_TMPL, encoding="utf-8")
    result = check_l2(model)
    assert result.verdict is Verdict.FAIL
