"""One-screen report. Never describes a model as safe."""

from __future__ import annotations

import sys
from typing import TextIO

from model_quarantine.models import HASH_NOTE, CheckResult, Verdict
from model_quarantine.names import CLI_NAME


def format_report(result: CheckResult) -> str:
    lines = [
        f"{result.verdict.value} {result.repo} @ {result.revision}",
        f"quarantine: {result.quarantine_id}",
    ]
    for layer in result.layers:
        lines.append(f"{layer.layer} {layer.title} {layer.verdict.value}  {layer.reason}")
    lines.append(HASH_NOTE)
    if result.approved and result.approval:
        lines.append(f"承認済み  理由: {result.approval.reason}")
    if result.placed_at:
        lines.append(f"配置: {result.placed_at}")
    elif result.verdict is Verdict.FAIL:
        lines.append("隔離に残す。FAIL は承認できない")
    elif not result.usable:
        lines.append(
            f'隔離に残す。使う場合: {CLI_NAME} approve {result.quarantine_id} --reason "..."'
        )
    return "\n".join(lines) + "\n"


def print_report(result: CheckResult, stream: TextIO | None = None) -> None:
    (stream or sys.stdout).write(format_report(result))
