from __future__ import annotations

import json
import os
import pickle
from pathlib import Path

import pytest
from gguf_radar.cdr import build_test_gguf

from model_quarantine.checker import check_path
from model_quarantine.cli import main
from model_quarantine.config import load_settings
from model_quarantine.errors import ModelQuarantineError
from model_quarantine.models import EXIT_ERROR, EXIT_FAIL, EXIT_PASS, EXIT_WARN
from model_quarantine.names import CLI_NAME
from model_quarantine.place import place_if_usable
from tests.conftest import REV, TRUSTED_REPO, FakeHub, write_safetensors_model

CLEAN_TMPL = "{% for m in messages %}{{ m.role }}: {{ m.content }}{% endfor %}"
MALICIOUS_TMPL = "{{ ''.__class__.__subclasses__() }}"


class _Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


def test_cli_name_is_central() -> None:
    assert CLI_NAME == "mq"


def test_check_json_pass_exit_0(iso_env: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    model = write_safetensors_model(iso_env / "model")
    hub = FakeHub(model)

    def fake_live(*_a, **_k):
        return hub

    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: hub)
    code = main(
        [
            "check",
            str(model),
            "--repo",
            TRUSTED_REPO,
            "--rev",
            REV,
            "--json",
            "--non-interactive",
        ]
    )
    assert code == EXIT_PASS
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "PASS"
    assert payload["usable"] is True
    assert "disclaimer" in payload
    assert "safe" not in payload["disclaimer"].lower() or "not a guarantee" in payload["disclaimer"]
    layers = {item["layer"]: item["verdict"] for item in payload["layers"]}
    assert layers["L0"] == "PASS"
    assert layers["L1"] == "PASS"


def test_check_warn_exit_2(iso_env: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    model = write_safetensors_model(iso_env / "model", code="x = 1\n")
    hub = FakeHub(model)
    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: hub)
    code = main(
        ["check", str(model), "--repo", TRUSTED_REPO, "--rev", REV, "--json", "--non-interactive"]
    )
    assert code == EXIT_WARN
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "WARN"
    assert payload["usable"] is False


def test_check_fail_hash_exit_1(iso_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    model = write_safetensors_model(iso_env / "model")
    hub = FakeHub(model)
    hub.mismatch = True
    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: hub)
    code = main(
        ["check", str(model), "--repo", TRUSTED_REPO, "--rev", REV, "--json", "--non-interactive"]
    )
    assert code == EXIT_FAIL


def test_approve_requires_reason(iso_env: Path) -> None:
    model = write_safetensors_model(iso_env / "model")
    with pytest.raises(SystemExit):
        main(["approve", str(model)])


def test_approve_records_reason(iso_env: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    model = write_safetensors_model(iso_env / "model", code="x = 1\n")
    hub = FakeHub(model)
    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: hub)
    warn = main(
        ["check", str(model), "--repo", TRUSTED_REPO, "--rev", REV, "--json", "--non-interactive"]
    )
    assert warn == EXIT_WARN
    capsys.readouterr()
    code = main(
        [
            "approve",
            str(model),
            "--reason",
            "reviewed bundled loader",
            "--repo",
            TRUSTED_REPO,
            "--rev",
            REV,
            "--json",
            "--offline",
        ]
    )
    assert code == EXIT_PASS
    payload = json.loads(capsys.readouterr().out)
    assert payload["approved"] is True
    assert payload["approval"]["reason"] == "reviewed bundled loader"
    assert payload["approval"]["approved_at"]
    # Recheck is usable because approval is bound to the content digest.
    again = main(
        ["check", str(model), "--repo", TRUSTED_REPO, "--rev", REV, "--json", "--non-interactive"]
    )
    assert again == EXIT_PASS


def test_no_force_flag() -> None:
    with pytest.raises(SystemExit):
        main(["approve", "/tmp", "--force"])


def test_place_rejects_destination_that_overlaps_source(iso_env: Path) -> None:
    source = write_safetensors_model(iso_env / "slot" / "rev")
    settings = load_settings()
    hub = FakeHub(source)
    result = check_path(
        source, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert result.usable

    with pytest.raises(ModelQuarantineError, match="overlaps"):
        place_if_usable(result, source, source)
    assert (source / "model.safetensors").is_file()

    ancestor = source.parent
    sibling = ancestor / "keep-me.txt"
    sibling.write_text("stay", encoding="utf-8")
    with pytest.raises(ModelQuarantineError, match="overlaps"):
        place_if_usable(result, source, ancestor)
    assert (source / "model.safetensors").is_file()
    assert sibling.read_text(encoding="utf-8") == "stay"

    nested = source / "nested-dest"
    with pytest.raises(ModelQuarantineError, match="overlaps"):
        place_if_usable(result, source, nested)
    assert (source / "model.safetensors").is_file()
    assert not nested.exists()


def test_place_rejects_contents_changed_after_check(iso_env: Path) -> None:
    source = write_safetensors_model(iso_env / "slot")
    settings = load_settings()
    hub = FakeHub(source)
    result = check_path(
        source, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert result.usable
    (source / "modeling_late.py").write_text("x = 1\n", encoding="utf-8")
    dest = iso_env / "placed"
    dest.mkdir()
    (dest / "previous.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(ModelQuarantineError, match="checked inventory"):
        place_if_usable(result, source, dest)
    assert (dest / "previous.txt").read_text(encoding="utf-8") == "keep"
    assert not (dest / "modeling_late.py").exists()
    assert not any(dest.parent.glob(".placed.staging-*"))


def test_place_does_not_copy_directory_symlink_contents(iso_env: Path) -> None:
    source = write_safetensors_model(iso_env / "slot")
    hidden = iso_env / "hidden"
    hidden.mkdir()
    (hidden / "modeling_hidden.py").write_text("x = 1\n", encoding="utf-8")
    settings = load_settings()
    hub = FakeHub(source)
    result = check_path(
        source, settings=settings, repo=TRUSTED_REPO, revision=REV, hub=hub
    )
    assert result.usable
    (source / "linked").symlink_to(hidden, target_is_directory=True)
    dest = iso_env / "placed"
    with pytest.raises(ModelQuarantineError, match="directory symlink"):
        place_if_usable(result, source, dest)
    assert not dest.exists()
    assert not (iso_env / "placed" / "linked" / "modeling_hidden.py").exists()


def test_pull_places_pass_and_keeps_fail_in_quarantine(
    iso_env: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    src = write_safetensors_model(iso_env / "src")
    hub = FakeHub(src)
    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: hub)
    dest = iso_env / "placed"
    code = main(["pull", f"{TRUSTED_REPO}@{REV}", "--dest", str(dest), "--json", "--non-interactive"])
    assert code == EXIT_PASS
    payload = json.loads(capsys.readouterr().out)
    assert payload["placed_at"]
    assert (Path(payload["placed_at"]) / "model.safetensors").is_file()

    bad = iso_env / "bad-src"
    bad.mkdir()
    (bad / "pytorch_model.bin").write_bytes(pickle.dumps(_Evil()))
    bad_hub = FakeHub(bad)
    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: bad_hub)
    dest2 = iso_env / "placed-bad"
    code = main(["pull", f"{TRUSTED_REPO}@{REV}", "--dest", str(dest2), "--json", "--non-interactive"])
    assert code == EXIT_FAIL
    payload = json.loads(capsys.readouterr().out)
    assert payload["placed_at"] is None
    assert payload["quarantine_path"]
    assert Path(payload["quarantine_path"]).is_dir()
    assert not dest2.exists() or not any(dest2.rglob("pytorch_model.bin"))


def test_pull_malicious_template_stays_quarantined(
    iso_env: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    src = iso_env / "gguf-src"
    src.mkdir()
    build_test_gguf(src / "model.gguf", chat_template=MALICIOUS_TMPL)
    hub = FakeHub(src)
    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: hub)
    dest = iso_env / "placed-gguf"
    code = main(["pull", f"{TRUSTED_REPO}@{REV}", "--dest", str(dest), "--json", "--non-interactive"])
    assert code == EXIT_FAIL
    payload = json.loads(capsys.readouterr().out)
    assert payload["quarantine_path"]
    l2 = next(layer for layer in payload["layers"] if layer["layer"] == "L2")
    assert l2["verdict"] == "FAIL"


def test_scan_fail_outranks_warn(iso_env: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    root = iso_env / "models"
    write_safetensors_model(root / "warn-model", code="x = 1\n")
    fail_dir = root / "fail-model"
    fail_dir.mkdir()
    (fail_dir / "pytorch_model.bin").write_bytes(pickle.dumps(_Evil()))
    hub = FakeHub(root / "warn-model")
    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: hub)
    code = main(["scan", str(root), "--json", "--offline", "--non-interactive"])
    assert code == EXIT_FAIL
    payload = json.loads(capsys.readouterr().out)
    verdicts = {item["verdict"] for item in payload["results"]}
    assert "FAIL" in verdicts
    assert "WARN" in verdicts


def test_scan_directory(iso_env: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    root = iso_env / "models"
    write_safetensors_model(root / "one")
    hub = FakeHub(root / "one")
    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: hub)
    code = main(["scan", str(root), "--repo", TRUSTED_REPO, "--rev", REV, "--json", "--offline"])
    # offline L1 is WARN because hashes are not compared
    assert code == EXIT_WARN
    payload = json.loads(capsys.readouterr().out)
    assert payload["results"]


def test_human_report_never_says_safe(iso_env: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    model = write_safetensors_model(iso_env / "model")
    hub = FakeHub(model)
    monkeypatch.setattr("model_quarantine.cli.LiveHubClient", lambda token=None: hub)
    code = main(["check", str(model), "--repo", TRUSTED_REPO, "--rev", REV, "--non-interactive"])
    assert code == EXIT_PASS
    out = capsys.readouterr().out
    assert "PASS" in out
    assert "安全の保証ではない" in out
    assert "このモデルは安全" not in out


def test_tool_error_exit_4() -> None:
    code = main(["check", "/no/such/model-path", "--offline", "--non-interactive"])
    assert code == EXIT_ERROR
