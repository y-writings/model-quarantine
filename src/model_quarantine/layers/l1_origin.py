"""L1: inventory hashes and publisher trust. A match is not a safety claim."""

from __future__ import annotations

from model_quarantine.models import HASH_NOTE, LayerResult, Verdict
from model_quarantine.trust import is_trusted, publisher_of


def check_l1(*, repo: str, trusted: set[str], hash_ok: bool, hash_details: list[str]) -> LayerResult:
    pub = publisher_of(repo)
    origin = (
        f"信頼リストの配布元 ({pub})" if is_trusted(repo, trusted) else f"信頼リスト外の配布元 ({pub})"
    )
    details = list(hash_details)
    details.append(HASH_NOTE)
    if not hash_ok:
        return LayerResult("L1", "出どころ", Verdict.FAIL, "ハッシュが inventory と一致しない", details)
    if not is_trusted(repo, trusted):
        return LayerResult(
            "L1",
            "出どころ",
            Verdict.WARN,
            f"{origin}、ハッシュは HF と一致",
            details,
        )
    return LayerResult(
        "L1",
        "出どころ",
        Verdict.PASS,
        f"{origin}、ハッシュは HF と一致",
        details,
    )
