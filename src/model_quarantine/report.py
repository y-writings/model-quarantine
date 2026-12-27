"""One-screen human report. Never describes a model as safe."""

from __future__ import annotations

import sys
from typing import TextIO

from model_quarantine.models import CheckResult, Verdict
from model_quarantine.names import CLI_NAME

MARK = {
    Verdict.PASS: "PASS",
    Verdict.WARN: "WARN",
    Verdict.FAIL: "FAIL",
    Verdict.UNCHECKED: "UNCHECKED",
}

ICON = {
    Verdict.PASS: "✅",
    Verdict.WARN: "⚠️",
    Verdict.FAIL: "❌",
    Verdict.UNCHECKED: "❔",
}


def format_report(result: CheckResult) -> str:
    ident = result.repo or result.path
    rev = result.revision or "-"
    lines = [f"{ICON[result.verdict]} {ident} @ {rev}"]
    if result.cache_hit:
        lines.append("   (cache hit: ハッシュ再計算のみ)")
    for layer in result.layers:
        lines.append(f"   {layer.layer} {layer.title:<8} {MARK[layer.verdict]:<4}  {layer.reason}")
        if layer.verdict is not Verdict.PASS:
            for detail in layer.details[:30]:
                for part in str(detail).splitlines() or [""]:
                    lines.append(f"      {part}")
    if result.approved and result.approval:
        lines.append(f"   承認済み  理由: {result.approval.reason}  ({result.approval.approved_at})")
    if result.usable:
        lines.append("→ 使用可（チェック通過は安全の保証ではない）")
    elif result.verdict is Verdict.FAIL:
        lines.append("→ ブロック（隔離に残す）")
    elif result.verdict is Verdict.WARN:
        lines.append("→ 保留（人の確認が必要。非対話ではブロック扱い）")
    else:
        lines.append("→ 未検査")
    if result.quarantine_path and not result.usable:
        lines.append(f"   隔離: {result.quarantine_path}")
    if result.placed_at:
        lines.append(f"   配置: {result.placed_at}")
    lines.append(f"   上書きする場合: {CLI_NAME} approve <path> --reason \"...\"")
    return "\n".join(lines) + "\n"


def print_report(result: CheckResult, stream: TextIO | None = None) -> None:
    (stream or sys.stdout).write(format_report(result))


def prompt_review(result: CheckResult, stream: TextIO | None = None) -> str:
    """Ask 承認 / 拒否 / あとで. Returns approve|reject|later."""
    out = stream or sys.stdout
    out.write(format_report(result))
    out.write("確認が必要な項目があります。差分や該当コードは上に表示しています。\n")
    out.write("承認 / 拒否 / あとで  [a/r/l]: ")
    out.flush()
    try:
        answer = input().strip().lower()
    except EOFError:
        return "later"
    if answer in {"a", "approve", "承認"}:
        return "approve"
    if answer in {"r", "reject", "拒否"}:
        return "reject"
    return "later"
