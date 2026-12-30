from __future__ import annotations

import json
import shutil
import subprocess
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from model_quarantine.cli import main
from model_quarantine.config import load_settings
from model_quarantine.errors import ModelQuarantineError
from model_quarantine.models import EXIT_ERROR, EXIT_FAIL, EXIT_PASS, EXIT_UNCHECKED, EXIT_WARN, Verdict
from model_quarantine.names import CLI_NAME
from model_quarantine.pipeline import approve, pull
from model_quarantine.report import format_report
from tests.conftest import (
    CLEAN_TMPL,
    MALICIOUS_TMPL,
    REV,
    TRUSTED_REPO,
    UNTRUSTED_REPO,
    FakeHub,
    default_files,
)


def _settings(tmp_path: Path):
    return load_settings(quarantine_dir=tmp_path / "quarantine")


def _pull(tmp_path: Path, hub: FakeHub, repo: str = TRUSTED_REPO, spec: str | None = None):
    dest = tmp_path / "dest"
    return pull(spec or f"{repo}@{REV}", dest=dest, settings=_settings(tmp_path), hub=hub), dest


def test_pass_places_verified_files(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    result, dest = _pull(iso_env, hub)
    assert result.verdict is Verdict.PASS
    assert result.usable
    assert result.exit_code() == EXIT_PASS
    assert (dest / "model.safetensors").is_file()
    assert not (dest / "model.safetensors").is_symlink()
    assert result.placed_at == str(dest)
    assert hub.resolved == []


def test_omitted_revision_is_resolved_once(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    result, _dest = _pull(iso_env, hub, spec=TRUSTED_REPO)
    assert result.revision == REV
    assert hub.resolved == [(TRUSTED_REPO, None)]


def test_short_revision_and_local_path_are_rejected(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    with pytest.raises(ModelQuarantineError, match="40-character"):
        pull(f"{TRUSTED_REPO}@main", dest=iso_env / "dest", settings=_settings(iso_env), hub=hub)
    local = iso_env / "local-model"
    local.mkdir()
    with pytest.raises(ModelQuarantineError, match="local path"):
        pull(str(local), dest=iso_env / "dest", settings=_settings(iso_env), hub=hub)


def test_hash_mismatch_fails_and_stays_in_quarantine(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    hub.oid_override["model.safetensors"] = "0" * 64
    result, dest = _pull(iso_env, hub)
    assert result.verdict is Verdict.FAIL
    assert result.exit_code() == EXIT_FAIL
    assert not dest.exists()
    tree = iso_env / "quarantine" / result.quarantine_id / "tree"
    assert (tree / "model.safetensors").is_file()


def test_inventory_mismatch_missing_file_fails(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    hub.skip_download.add("config.json")
    result, dest = _pull(iso_env, hub)
    assert result.verdict is Verdict.FAIL
    assert not dest.exists()
    assert any("config.json" in detail for detail in result.layers[0].details)


def test_extra_file_fails(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    hub.extra_download["notes.txt"] = b"extra"
    result, dest = _pull(iso_env, hub)
    assert result.verdict is Verdict.FAIL
    assert not dest.exists()
    assert any("notes.txt" in detail for detail in result.layers[0].details)


def test_symlink_fails(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    hub.symlink_download = "model.safetensors"
    result, dest = _pull(iso_env, hub)
    assert result.verdict is Verdict.FAIL
    assert not dest.exists()
    assert any("symlink" in detail for detail in result.layers[0].details)


def test_path_escape_fails(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    hub.escape_path = "../outside.txt"
    result, dest = _pull(iso_env, hub)
    assert result.verdict is Verdict.FAIL
    assert not dest.exists()
    assert any("escapes" in detail for detail in result.layers[0].details)


def test_pickle_file_fails_without_scanning(iso_env: Path) -> None:
    hub = FakeHub(default_files(**{"pytorch_model.bin": b"not-a-real-pickle"}))
    result, dest = _pull(iso_env, hub)
    assert result.verdict is Verdict.FAIL
    assert not dest.exists()
    assert any("pickle" in detail for detail in result.layers[0].details)


def test_untrusted_publisher_warns(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    result, dest = _pull(iso_env, hub, repo=UNTRUSTED_REPO)
    assert result.verdict is Verdict.WARN
    assert result.exit_code() == EXIT_WARN
    assert not dest.exists()
    assert result.layers[1].verdict is Verdict.WARN


def test_template_presence_passes_when_radar_is_clean(iso_env: Path) -> None:
    hub = FakeHub(default_files(**{"chat_template.jinja": CLEAN_TMPL.encode()}))
    result, dest = _pull(iso_env, hub)
    assert result.layers[2].verdict is Verdict.PASS
    assert "template present" in result.layers[2].reason
    assert result.verdict is Verdict.PASS
    assert dest.exists()


def test_malicious_template_fails(iso_env: Path) -> None:
    hub = FakeHub(default_files(**{"chat_template.jinja": MALICIOUS_TMPL.encode()}))
    result, dest = _pull(iso_env, hub)
    assert result.layers[2].verdict is Verdict.FAIL
    assert result.verdict is Verdict.FAIL
    assert not dest.exists()


def test_gguf_radar_verdicts(iso_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_scan(path):
        verdict = path.read_text(encoding="utf-8")
        return SimpleNamespace(verdict=verdict, error=None, template_findings=[])

    monkeypatch.setattr("gguf_radar.hf_scanner.scan_local_gguf", fake_scan)
    for radar, expected in (
        ("CLEAN", Verdict.PASS),
        ("SUSPICIOUS", Verdict.WARN),
        ("MALICIOUS", Verdict.FAIL),
    ):
        hub = FakeHub(default_files(**{"model.gguf": radar.encode()}))
        # safetensors plus gguf is allowed; radar verdict comes from the gguf bytes.
        case_dir = iso_env / radar
        case_dir.mkdir()
        result, dest = _pull(case_dir, hub)
        assert result.layers[2].verdict is expected
        if expected is Verdict.PASS:
            assert dest.exists()
        else:
            assert not dest.exists()


def test_python_file_and_auto_map_warn(iso_env: Path) -> None:
    hub = FakeHub(default_files(**{"modeling_demo.py": b"print('hi')\n"}))
    result, dest = _pull(iso_env, hub)
    assert result.layers[3].verdict is Verdict.WARN
    assert result.verdict is Verdict.WARN
    assert not dest.exists()

    hub = FakeHub(
        default_files(
            **{
                "config.json": json.dumps(
                    {"auto_map": {"AutoModel": "modeling_demo.Demo"}}
                ).encode()
            }
        )
    )
    result, dest = _pull(iso_env / "auto", hub)
    (iso_env / "auto").mkdir(exist_ok=True)
    assert result.layers[3].verdict is Verdict.WARN
    assert not dest.exists()


def test_approve_warn_places_and_records_reason(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    result, dest = _pull(iso_env, hub, repo=UNTRUSTED_REPO)
    approved = approve(
        result.quarantine_id,
        reason="publisher reviewed",
        settings=_settings(iso_env),
    )
    assert approved.approved
    assert approved.approval is not None
    assert approved.approval.reason == "publisher reviewed"
    assert approved.approval.repo == UNTRUSTED_REPO
    assert approved.approval.revision == REV
    assert approved.approval.files
    assert approved.exit_code() == EXIT_PASS
    assert (dest / "config.json").is_file()


def test_approve_places_at_pull_time_destination(
    iso_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub = FakeHub(default_files())
    work = iso_env / "work"
    other = iso_env / "other"
    work.mkdir()
    other.mkdir()
    monkeypatch.chdir(work)
    result = pull(
        f"{UNTRUSTED_REPO}@{REV}",
        dest=Path("models/example"),
        settings=_settings(iso_env),
        hub=hub,
    )
    assert result.verdict is Verdict.WARN
    assert result.dest == str((work / "models" / "example").resolve())
    monkeypatch.chdir(other)
    approved = approve(
        result.quarantine_id,
        reason="publisher reviewed",
        settings=_settings(iso_env),
    )
    assert approved.placed_at == str((work / "models" / "example").resolve())
    assert (work / "models" / "example" / "config.json").is_file()
    assert not (other / "models" / "example").exists()


def test_fail_cannot_be_approved(iso_env: Path) -> None:
    hub = FakeHub(default_files(**{"weights.bin": b"pickle"}))
    result, dest = _pull(iso_env, hub)
    with pytest.raises(ModelQuarantineError, match="FAIL"):
        approve(result.quarantine_id, reason="no", settings=_settings(iso_env))
    assert not dest.exists()


def test_approve_requires_reason(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    result, _dest = _pull(iso_env, hub, repo=UNTRUSTED_REPO)
    with pytest.raises(ModelQuarantineError, match="reason"):
        approve(result.quarantine_id, reason="  ", settings=_settings(iso_env))


def test_dest_must_be_missing_or_empty(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    dest = iso_env / "dest"
    dest.mkdir()
    (dest / "keep.txt").write_text("nope", encoding="utf-8")
    with pytest.raises(ModelQuarantineError, match="not empty"):
        pull(f"{TRUSTED_REPO}@{REV}", dest=dest, settings=_settings(iso_env), hub=hub)
    assert (dest / "keep.txt").read_text(encoding="utf-8") == "nope"


def test_cli_json_and_exit_codes(iso_env: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    hub = FakeHub(default_files())
    monkeypatch.setattr("model_quarantine.cli.make_hub", lambda token: hub)
    dest = iso_env / "cli-dest"
    code = main(["pull", f"{TRUSTED_REPO}@{REV}", "--dest", str(dest), "--json"])
    assert code == EXIT_PASS
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "PASS"
    assert payload["revision"] == REV
    assert payload["placed_at"] == str(dest)
    assert payload["files"]

    hub = FakeHub(default_files())
    monkeypatch.setattr("model_quarantine.cli.make_hub", lambda token: hub)
    code = main(["pull", f"{UNTRUSTED_REPO}@{REV}", "--dest", str(iso_env / "warn-dest"), "--json"])
    assert code == EXIT_WARN
    payload = json.loads(capsys.readouterr().out)
    qid = payload["quarantine_id"]
    code = main(["approve", qid, "--reason", "reviewed", "--json"])
    assert code == EXIT_PASS

    code = main(["approve", "missing-id", "--reason", "reviewed"])
    assert code == EXIT_UNCHECKED

    code = main(["pull", f"{TRUSTED_REPO}@short", "--dest", str(iso_env / "bad")])
    assert code == EXIT_ERROR


def test_cli_name_is_mqur() -> None:
    assert CLI_NAME == "mqur"


def test_cli_help_uses_mqur(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        main(["--help"])
    assert raised.value.code == 0
    help_text = capsys.readouterr().out
    assert help_text.startswith(f"usage: {CLI_NAME}")
    assert "mqur" in help_text


def test_project_scripts_match_cli_name() -> None:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    scripts = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["scripts"]
    assert list(scripts) == [CLI_NAME]
    assert scripts[CLI_NAME] == "model_quarantine.cli:main"


def test_mqur_console_script_help() -> None:
    mqur = shutil.which(CLI_NAME)
    assert mqur is not None, f"{CLI_NAME} is not on PATH; install the package first"
    completed = subprocess.run(
        [mqur, "--help"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0
    assert completed.stdout.startswith(f"usage: {CLI_NAME}")
    assert "mqur" in completed.stdout


def test_warn_report_suggests_mqur_approve(iso_env: Path) -> None:
    hub = FakeHub(default_files())
    result, _dest = _pull(iso_env, hub, repo=UNTRUSTED_REPO)
    report = format_report(result)
    assert f'{CLI_NAME} approve {result.quarantine_id} --reason "..."' in report
    assert "mqur approve" in report

