"""L2: GGUF and chat-template checks via gguf-radar. Templates are never executed."""

from __future__ import annotations

import json
from pathlib import Path

from model_quarantine.hashutil import read_prefix
from model_quarantine.inventory import TEMPLATE_NAMES, iter_files
from model_quarantine.models import LayerResult, Verdict

CLEAN_TMPL = "{% for m in messages %}{{ m.role }}: {{ m.content }}{% endfor %}"


def _gguf_files(root: Path) -> list[Path]:
    files = iter_files(root) if root.is_dir() else [root]
    out = []
    for path in files:
        try:
            magic = read_prefix(path, 4)
        except OSError:
            continue
        if magic == b"GGUF" or path.suffix.lower() == ".gguf":
            out.append(path)
    return out


def _template_files(root: Path) -> list[Path]:
    if root.is_file():
        if root.name in TEMPLATE_NAMES or root.suffix.lower() == ".jinja":
            return [root]
        return []
    found = []
    for path in iter_files(root):
        if path.name in TEMPLATE_NAMES or path.suffix.lower() == ".jinja":
            found.append(path)
    return found


def _map_radar(verdict: str) -> Verdict:
    if verdict == "MALICIOUS":
        return Verdict.FAIL
    if verdict in {"SUSPICIOUS", "INCOMPLETE", "ERROR"}:
        return Verdict.WARN
    return Verdict.PASS


def _scan_gguf(path: Path) -> tuple[Verdict, str, list[str]]:
    from gguf_radar.hf_scanner import scan_local_gguf

    result = scan_local_gguf(path)
    details: list[str] = []
    if result.error:
        details.append(f"{path.name}: {result.error}")
    if result.overlay_bytes:
        details.append(f"{path.name}: 末尾に {result.overlay_bytes} バイトの追加データ")
    if result.slack_nonzero_bytes:
        details.append(f"{path.name}: パディングに非ゼロ {result.slack_nonzero_bytes} バイト")
    for finding in result.template_findings:
        details.append(
            f"{path.name}: template {finding.severity} {finding.category}: {finding.description}"
        )
    mapped = _map_radar(result.verdict)
    return mapped, result.verdict, details


def _scan_template_file(path: Path) -> tuple[Verdict, list[str]]:
    from gguf_radar.hf_scanner import scan_targets

    results = scan_targets([str(path)])
    details: list[str] = []
    worst = Verdict.PASS
    radar_verdict = "CLEAN"
    for item in results:
        radar_verdict = item.verdict
        mapped = _map_radar(item.verdict)
        if mapped is Verdict.FAIL:
            worst = Verdict.FAIL
        elif mapped is Verdict.WARN and worst is not Verdict.FAIL:
            worst = Verdict.WARN
        for file_res in item.files:
            for finding in file_res.template_findings:
                details.append(
                    f"{path.name}: {finding.severity} {finding.category}: {finding.description}"
                )
        if item.error:
            details.append(f"{path.name}: {item.error}")
    if worst is Verdict.PASS and radar_verdict == "CLEAN":
        return Verdict.PASS, details
    if not details:
        details.append(f"{path.name}: gguf-radar {radar_verdict}")
    return worst, details


def _normalize_template(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text[:-1] if text.endswith("\n") else text


def _sidecar_templates(path: Path) -> dict[str, str]:
    from gguf_radar.compare_template import templates_from_config_text

    try:
        text = path.read_text(encoding="utf-8")
        return templates_from_config_text(path.name, text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return {}


def _base_templates(base: str) -> tuple[dict[str, str] | None, str | None]:
    from gguf_radar.compare_template import (
        CompareError,
        load_base_templates,
        make_hub_client,
        parse_base_option,
    )

    try:
        choice = parse_base_option(base)
        hub = None if choice.local_path else make_hub_client()
        templates, _origin = load_base_templates(choice, hub)
    except (CompareError, OSError, ValueError) as exc:
        return None, str(exc)
    return templates, None


def _compare_sidecar(path: Path, base: str) -> tuple[Verdict, list[str]]:
    local = _sidecar_templates(path)
    if not local:
        return Verdict.WARN, [f"{path.name}: chat template を読めない"]
    remote, error = _base_templates(base)
    if remote is None:
        return Verdict.WARN, [f"{path.name}: compare-template error: {error}"]
    details: list[str] = []
    differed = False
    for name, text in local.items():
        expected = remote.get(name) or remote.get("default")
        if expected is None or _normalize_template(text) != _normalize_template(expected):
            differed = True
            details.append(f"{path.name}: 元モデルと template 差分あり ({name})")
    if differed:
        return Verdict.WARN, details
    return Verdict.PASS, [f"{path.name}: 元モデルと template 差分なし"]


def _compare_local_gguf(target: Path, base: str) -> tuple[Verdict, list[str]]:
    from gguf_radar.compare_template import (
        read_target_metadata_local,
        templates_from_gguf_metadata,
    )

    try:
        local = templates_from_gguf_metadata(read_target_metadata_local(target))
    except (OSError, ValueError) as exc:
        return Verdict.WARN, [f"{target.name}: compare-template error: {exc}"]
    remote, error = _base_templates(base)
    if remote is None:
        return Verdict.WARN, [f"{target.name}: compare-template error: {error}"]
    expected = remote.get("default") or next(iter(remote.values()), None)
    actual = local.get("default") or next(iter(local.values()), None)
    if actual is None or expected is None:
        return Verdict.WARN, [f"{target.name}: chat template を読めない"]
    if _normalize_template(actual) != _normalize_template(expected):
        return Verdict.WARN, [f"{target.name}: 元モデルと template 差分あり"]
    return Verdict.PASS, [f"{target.name}: 元モデルと template 差分なし"]


def _compare_base(target: Path, base: str) -> tuple[Verdict, list[str]]:
    from gguf_radar.compare_template import compare_target, make_hub_client

    if Path(base).expanduser().is_file():
        return _compare_local_gguf(target, base)
    hub = make_hub_client()
    result = compare_target(str(target), base, hub)
    details: list[str] = []
    if result.error:
        return Verdict.WARN, [f"compare-template error: {result.error}"]
    if result.result == "IDENTICAL":
        return Verdict.PASS, ["元モデルと template 差分なし"]
    for group in result.groups:
        details.append(f"compare-template {group.result}")
        for comparison in group.comparisons:
            if comparison.diff:
                details.extend(comparison.diff[:80])
    if result.result in {"DIFFERENT", "OLDER"}:
        return Verdict.WARN, details or [f"元モデルと template が {result.result}"]
    return Verdict.WARN, details or [f"compare-template {result.result}"]


def _remote_base(base: str) -> bool:
    path = Path(base).expanduser()
    return not path.exists()


def check_l2(root: Path, *, base: str | None = None, offline: bool = False) -> LayerResult:
    ggufs = _gguf_files(root)
    templates = _template_files(root)
    details: list[str] = []
    verdict = Verdict.PASS
    reasons: list[str] = []

    if not ggufs and not templates:
        return LayerResult("L2", "template", Verdict.PASS, "chat template なし", [])

    for path in ggufs:
        mapped, radar, file_details = _scan_gguf(path)
        details.extend(file_details)
        if mapped is Verdict.FAIL:
            verdict = Verdict.FAIL
            reasons.append(f"{path.name}: gguf-radar {radar}")
        elif mapped is Verdict.WARN and verdict is not Verdict.FAIL:
            verdict = Verdict.WARN
            reasons.append(f"{path.name}: gguf-radar {radar}")
        else:
            reasons.append(f"{path.name}: gguf-radar {radar}")

    for path in templates:
        mapped, file_details = _scan_template_file(path)
        details.extend(file_details)
        if mapped is Verdict.FAIL:
            verdict = Verdict.FAIL
            reasons.append(f"{path.name}: MALICIOUS または要確認")
        elif mapped is Verdict.WARN and verdict is not Verdict.FAIL:
            verdict = Verdict.WARN
            reasons.append(f"{path.name}: SUSPICIOUS")

    if base:
        targets: list[tuple[Path, bool]] = [(path, True) for path in ggufs]
        targets.extend((path, False) for path in templates)
        if not targets and root.is_file():
            targets.append((root, True))
        compared_ok = True
        remote_unavailable = offline and _remote_base(base)
        if remote_unavailable:
            verdict = Verdict.WARN if verdict is not Verdict.FAIL else verdict
            compared_ok = False
            reasons.append("オフラインのため元モデルとの比較ができない")
            details.append(f"offline: remote base comparison unavailable ({base})")
        for target, is_gguf in targets:
            if remote_unavailable:
                break
            mapped, diff_details = (
                _compare_base(target, base) if is_gguf else _compare_sidecar(target, base)
            )
            details.extend(diff_details)
            if mapped is Verdict.WARN and verdict is not Verdict.FAIL:
                verdict = Verdict.WARN
                compared_ok = False
                reasons.append(f"{target.name}: 元モデルと template 差分あり")
            elif mapped is not Verdict.PASS:
                compared_ok = False
        if compared_ok:
            reasons.append("元モデルと差分なし")

    if verdict is Verdict.FAIL:
        reason = "MALICIOUS 判定の template または GGUF（ブロック）"
    elif verdict is Verdict.WARN:
        reason = "；".join(reasons) or "template の確認が必要"
    else:
        reason = "；".join(reasons) if reasons else "問題なし"
        if base and "元モデルと差分なし" not in reason:
            reason = "元モデルと差分なし" if not ggufs else reason
    return LayerResult("L2", "template", verdict, reason, details)
