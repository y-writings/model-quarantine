"""L3: enumerate bundled Python and trust_remote_code hooks. Code is never imported."""

from __future__ import annotations

import json
import re
from pathlib import Path

from model_quarantine.inventory import iter_files
from model_quarantine.models import LayerResult, Verdict

CONFIG_NAMES = {"config.json", "tokenizer_config.json"}

DANGEROUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("network", re.compile(r"\b(socket|urllib|requests|httpx|aiohttp)\b")),
    ("subprocess", re.compile(r"\b(subprocess|os\.system|os\.popen|pty\.spawn)\b")),
    ("eval_exec", re.compile(r"\b(eval|exec|compile)\s*\(")),
    ("base64", re.compile(r"\bbase64\.(b64decode|decodebytes|b32decode)\b")),
    ("dynamic_import", re.compile(r"\b(__import__|importlib\.import_module)\b")),
]


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _scan_py(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [f"{path.name}: 読めない ({exc})"]
    hits = []
    for label, pattern in DANGEROUS_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    snippet_lines = text.splitlines()[:40]
    preview = "\n".join(snippet_lines)
    detail = f"{path.name}: パターン {', '.join(hits)}" if hits else f"{path.name}: 同梱コード"
    return [detail, preview]


def check_l3(root: Path) -> LayerResult:
    files = iter_files(root) if root.is_dir() else [root]
    py_files = [p for p in files if p.suffix == ".py"]
    details: list[str] = []
    auto_map = False
    custom_code = False

    for cfg in files:
        if cfg.name not in CONFIG_NAMES:
            continue
        data = _read_json(cfg)
        label = (
            cfg.relative_to(root).as_posix()
            if root.is_dir() and cfg.is_relative_to(root)
            else cfg.name
        )
        if data.get("auto_map"):
            auto_map = True
            details.append(f"{label}: auto_map={data.get('auto_map')!r}")
        if data.get("custom_code") or data.get("trust_remote_code"):
            custom_code = True
            details.append(f"{label}: custom_code / trust_remote_code")

    dangerous = False
    for path in py_files:
        scanned = _scan_py(path)
        details.extend(scanned)
        if any(label in scanned[0] for label, _ in DANGEROUS_PATTERNS):
            dangerous = True

    if not py_files and not auto_map and not custom_code:
        return LayerResult("L3", "同梱コード", Verdict.PASS, ".py なし", [])

    if dangerous:
        reason = "同梱 .py に危険パターンあり（最終判断は人、レビューまで保留）"
    elif py_files:
        reason = f"同梱 .py が {len(py_files)} 件（レビュー承認まで保留）"
    else:
        reason = "auto_map / trust_remote_code 対象（レビュー承認まで保留）"
    return LayerResult("L3", "同梱コード", Verdict.WARN, reason, details)
