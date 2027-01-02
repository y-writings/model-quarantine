import json
import subprocess
import sys
from pathlib import Path

import pytest

from model_quarantine.cli import main
from model_quarantine.models import EXIT_PASS, EXIT_WARN
from tests.conftest import REV, UNTRUSTED_REPO, FakeHub, default_files


def test_pull_uses_only_migrated_trust(iso_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("model_quarantine.cli.make_hub", lambda token: FakeHub(default_files()))
    legacy = iso_env / ".config/model-quarantine/trust.json"
    legacy.parent.mkdir(parents=True)
    legacy.write_text(json.dumps({"trusted": [UNTRUSTED_REPO.split("/")[0]]}))
    legacy.chmod(0o640)
    original = legacy.read_bytes()
    pull = ["pull", f"{UNTRUSTED_REPO}@{REV}", "--dest", str(iso_env / "dest")]
    assert main(pull) == EXIT_WARN

    for name in ("MQ_CONFIG_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(name, str(iso_env / "other"))
    monkeypatch.setenv("MQ_TRUST_FILE", str(iso_env / "other.json"))

    migrate = [sys.executable, "scripts/migrate_trust.py"]
    subprocess.run(migrate, check=True)
    subprocess.run(migrate, check=True)
    current = iso_env / ".config/yororaji/model-quarantine/trust.json"
    assert not legacy.exists()
    assert current.read_bytes() == original
    assert current.stat().st_mode & 0o777 == 0o640
    assert main(pull) == EXIT_PASS

    legacy.write_text("{}")
    assert subprocess.run(migrate).returncode != 0
    assert legacy.read_text() == "{}"
    assert current.read_bytes() == original

    legacy.unlink()
    subprocess.run([*migrate, "--rollback"], check=True)
    assert not current.exists()
    assert legacy.read_bytes() == original
    assert legacy.stat().st_mode & 0o777 == 0o640
