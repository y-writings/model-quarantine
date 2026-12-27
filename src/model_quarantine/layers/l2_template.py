"""L2: gguf-radar on GGUF files and chat templates. No base comparison."""

from __future__ import annotations

import json
from pathlib import Path

from model_quarantine.inventory import list_regular_files
from model_quarantine.models import LayerResult, Verdict


def _map_radar(verdict: str) -> Verdict:
    if verdict == "MALICIOUS":
        return Verdict.FAIL
    if verdict in {"SUSPICIOUS", "INCOMPLETE", "ERROR"}:
        return Verdict.WARN
    return Verdict.PASS


def _worse(current: Verdict, incoming: Verdict) -> Verdict:
    order = {Verdict.PASS: 0, Verdict.WARN: 1, Verdict.FAIL: 2}
    return incoming if order[incoming] > order[current] else current


def _has_chat_template(path: Path) -> bool:
    if path.suffix.lower() == ".jinja" or path.name in {"chat_template.jinja", "chat_template.json"}:
        return True
    if path.name != "tokenizer_config.json":
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and bool(data.get("chat_template"))


def _scan_gguf(path: Path) -> tuple[Verdict, str, list[str]]:
    from gguf_radar.hf_scanner import scan_local_gguf

    result = scan_local_gguf(path)
    details = [
        f"{path.name}: {finding.severity} {finding.description}"
        for finding in result.template_findings
    ]
    if result.error:
        details.append(f"{path.name}: {result.error}")
    return _map_radar(result.verdict), result.verdict, details


def _scan_template(path: Path) -> tuple[Verdict, str, list[str]]:
    from gguf_radar.hf_scanner import scan_local_template_file

    result = scan_local_template_file(path)
    details = [
        f"{path.name}: {finding.severity} {finding.description}"
        for finding in result.template_findings
    ]
    if result.error:
        details.append(f"{path.name}: {result.error}")
        return Verdict.WARN, "ERROR", details
    return _map_radar(result.verdict), result.verdict, details


def check_l2(root: Path) -> LayerResult:
    files = list_regular_files(root)
    ggufs = [path for path in files if path.suffix.lower() == ".gguf"]
    templates = [path for path in files if _has_chat_template(path)]
    if not ggufs and not templates:
        return LayerResult("L2", "template", Verdict.PASS, "chat template なし", [])

    verdict = Verdict.PASS
    reasons: list[str] = []
    details: list[str] = []
    for path in ggufs:
        mapped, radar, file_details = _scan_gguf(path)
        details.extend(file_details)
        verdict = _worse(verdict, mapped)
        reasons.append(f"{path.name}: gguf-radar {radar}")
    for path in templates:
        mapped, radar, file_details = _scan_template(path)
        details.extend(file_details)
        verdict = _worse(verdict, mapped)
        if mapped is Verdict.PASS:
            reasons.append(f"{path.name}: template present")
        else:
            reasons.append(f"{path.name}: gguf-radar {radar}")
    if verdict is Verdict.PASS and templates and not ggufs:
        reason = "template present"
    else:
        reason = "；".join(reasons) if reasons else "問題なし"
    return LayerResult("L2", "template", verdict, reason, details)
