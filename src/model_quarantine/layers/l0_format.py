"""L0: file format and pickle scanning. Pickles are never unpickled."""

from __future__ import annotations

import json
from pathlib import Path

from model_quarantine.hashutil import read_prefix
from model_quarantine.inventory import PICKLE_SUFFIXES, directory_symlinks, iter_files
from model_quarantine.models import LayerResult, Verdict

SAFETENSORS_SUFFIX = ".safetensors"
GGUF_MAGIC = b"GGUF"
ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
MAX_SAFETENSORS_HEADER = 100_000_000


def _looks_like_zip(path: Path) -> bool:
    try:
        head = read_prefix(path, 4)
    except OSError:
        return False
    return head[:4] in ZIP_MAGICS or head[:2] == b"PK"


def _looks_like_pickle(path: Path) -> bool:
    if path.suffix.lower() in PICKLE_SUFFIXES:
        return True
    try:
        head = read_prefix(path, 4)
    except OSError:
        return False
    # Protocol 2+ pickle starts with 0x80. ZIP containers are inspected even
    # when the filename claims another format.
    return head[:1] == b"\x80" or _looks_like_zip(path)


def _is_safetensors(path: Path) -> bool:
    """True only when the bytes match the safetensors layout, not just the suffix."""
    if _looks_like_zip(path):
        return False
    try:
        prefix = read_prefix(path, 8)
    except OSError:
        return False
    if len(prefix) < 8:
        return False
    header_len = int.from_bytes(prefix, "little")
    if header_len <= 1 or header_len > MAX_SAFETENSORS_HEADER:
        return False
    try:
        raw = read_prefix(path, 8 + min(header_len, MAX_SAFETENSORS_HEADER))
    except OSError:
        return False
    header = raw[8 : 8 + header_len]
    if len(header) != header_len or not header.lstrip().startswith(b"{"):
        return False
    try:
        parsed = json.loads(header)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(parsed, dict)


def _scan_pickle(path: Path) -> tuple[Verdict, list[str]]:
    from picklescan.scanner import SafetyLevel, scan_file_path

    details: list[str] = []
    try:
        result = scan_file_path(str(path))
    except Exception as exc:  # noqa: BLE001 — scanner failure is a FAIL for this file
        return Verdict.FAIL, [f"{path.name}: pickle scan failed: {exc}"]

    dangerous = [
        g for g in result.globals if g.safety in {SafetyLevel.Dangerous, SafetyLevel.Suspicious}
    ]
    if result.scan_err:
        return Verdict.FAIL, [f"{path.name}: pickle scan error"]
    if result.infected_files or any(g.safety is SafetyLevel.Dangerous for g in result.globals):
        for g in dangerous:
            details.append(f"{path.name}: {g.module}.{g.name} ({g.safety.value})")
        return Verdict.FAIL, details or [f"{path.name}: dangerous pickle globals"]
    if any(g.safety is SafetyLevel.Suspicious for g in result.globals):
        for g in dangerous:
            details.append(f"{path.name}: {g.module}.{g.name} ({g.safety.value})")
        return Verdict.WARN, details
    return Verdict.WARN, [f"{path.name}: pickle present; prefer safetensors"]


def check_l0(root: Path) -> LayerResult:
    linked = directory_symlinks(root) if root.is_dir() else []
    if linked:
        details = [
            f"{path.relative_to(root).as_posix()}: ディレクトリのシンボリックリンクは検査できない"
            for path in linked
        ]
        return LayerResult(
            "L0",
            "形式",
            Verdict.FAIL,
            "ディレクトリのシンボリックリンクがある（未検査の内容を配置しない）",
            details,
        )
    files = iter_files(root) if root.is_dir() else [root]
    pickle_files = [p for p in files if _looks_like_pickle(p)]
    safetensors = []
    invalid_safetensors = []
    for path in files:
        if path.suffix.lower() != SAFETENSORS_SUFFIX or path in pickle_files:
            continue
        if _is_safetensors(path):
            safetensors.append(path)
        else:
            invalid_safetensors.append(path)
    ggufs = []
    for path in files:
        try:
            magic = read_prefix(path, 4)
        except OSError:
            continue
        if magic == GGUF_MAGIC or path.suffix.lower() == ".gguf":
            ggufs.append(path)

    details: list[str] = []
    verdict = Verdict.PASS

    if pickle_files:
        worst = Verdict.WARN
        for path in pickle_files:
            file_verdict, file_details = _scan_pickle(path)
            details.extend(file_details)
            if file_verdict is Verdict.FAIL:
                worst = Verdict.FAIL
            elif file_verdict is Verdict.WARN and worst is not Verdict.FAIL:
                worst = Verdict.WARN
        verdict = worst
        if verdict is Verdict.FAIL:
            reason = "危険な pickle import を検出"
        else:
            reason = "pickle あり（問題なしでも safetensors への切り替えを推奨）"
        return LayerResult("L0", "形式", verdict, reason, details)

    if invalid_safetensors:
        return LayerResult(
            "L0",
            "形式",
            Verdict.WARN,
            ".safetensors という名前だが safetensors 形式ではない",
            [p.name for p in invalid_safetensors],
        )

    kinds = []
    if safetensors:
        kinds.append("safetensors")
    if ggufs:
        kinds.append("GGUF")
    if not kinds:
        # Config-only or unknown weights: warn so a person looks.
        return LayerResult(
            "L0",
            "形式",
            Verdict.WARN,
            "既知の重み形式（safetensors / GGUF）が見つからない",
            [p.name for p in files[:20]],
        )
    reason = " と ".join(kinds) + " のみ" if len(kinds) == 1 else "、".join(kinds)
    if len(kinds) == 1 and kinds[0] == "safetensors":
        reason = "safetensors のみ"
    return LayerResult("L0", "形式", Verdict.PASS, reason, details)
