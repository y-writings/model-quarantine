"""L3: bundled Python or auto_map needs a human. Code is never imported."""

from __future__ import annotations

import json
from pathlib import Path

from model_quarantine.inventory import list_regular_files
from model_quarantine.models import LayerResult, Verdict


def _auto_map(path: Path) -> object | None:
    if path.suffix.lower() != ".json":
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if isinstance(data, dict) and data.get("auto_map"):
        return data.get("auto_map")
    return None


def check_l3(root: Path) -> LayerResult:
    details: list[str] = []
    py_files = 0
    auto_map = False
    for path in list_regular_files(root):
        rel = path.relative_to(root).as_posix()
        if path.suffix == ".py":
            py_files += 1
            details.append(rel)
        mapped = _auto_map(path)
        if mapped is not None:
            auto_map = True
            details.append(f"{rel}: auto_map={mapped!r}")
    if not py_files and not auto_map:
        return LayerResult("L3", "同梱コード", Verdict.PASS, ".py なし", [])
    if py_files:
        reason = f"同梱 .py が {py_files} 件"
    else:
        reason = "auto_map あり"
    return LayerResult("L3", "同梱コード", Verdict.WARN, reason, details)
