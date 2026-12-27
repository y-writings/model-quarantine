"""L2: GGUF and chat-template checks via gguf-radar. Templates are never executed."""

from __future__ import annotations

from pathlib import Path

from model_quarantine.inventory import TEMPLATE_NAMES, iter_files
from model_quarantine.models import LayerResult, Verdict

CLEAN_TMPL = "{% for m in messages %}{{ m.role }}: {{ m.content }}{% endfor %}"


def _gguf_files(root: Path) -> list[Path]:
    files = iter_files(root) if root.is_dir() else [root]
    out = []
    for path in files:
        try:
            magic = path.read_bytes()[:4]
        except OSError:
            continue
        if magic == b"GGUF" or path.suffix.lower() == ".gguf":
            out.append(path)
    return out


def _template_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if root.name in TEMPLATE_NAMES else []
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


def _compare_base(target: Path, base: str) -> tuple[Verdict, list[str]]:
    from gguf_radar.compare_template import compare_target, make_hub_client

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


def check_l2(root: Path, *, base: str | None = None) -> LayerResult:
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

    if not ggufs:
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
        target = ggufs[0] if ggufs else root
        mapped, diff_details = _compare_base(target, base)
        details.extend(diff_details)
        if mapped is Verdict.WARN and verdict is not Verdict.FAIL:
            verdict = Verdict.WARN
            reasons.append("元モデルと template 差分あり")
        elif mapped is Verdict.PASS:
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
