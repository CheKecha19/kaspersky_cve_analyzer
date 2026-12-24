# scoring.py
from __future__ import annotations

from typing import Any, List, Optional, Tuple

import pandas as pd

from .circl import CirclResult
from .msrc import MsrcResult
from .nvd import NvdResult
from .osv import OsvResult
from .severity import sev_to_num


def _compute_priority(
    combined_sev: str, is_kev: bool, epss: Optional[float], has_exploit: bool
) -> str:
    sev_num = sev_to_num(combined_sev)
    if sev_num >= 5 and (is_kev or (epss is not None and epss > 0.5) or has_exploit):
        return "P1"
    if sev_num >= 4 and is_kev and epss is not None and epss > 0.5:
        return "P1"
    if sev_num >= 4 and (has_exploit or is_kev):
        return "P2"
    if sev_num >= 5:
        return "P2"
    return "P3"


def _compute_needs_attention(
    combined_sev: str, is_kev: bool, epss: Optional[float], has_exploit: bool
) -> str:
    sev_num = sev_to_num(combined_sev)
    if sev_num >= 4 or is_kev or (epss is not None and epss > 0.5) or has_exploit:
        return "Да"
    return "Нет"


def _compute_action(
    fixed_version: str,
    patch_urls: List[str],
    remediation_urls: List[str],
    exploit_urls: List[str],
    msrc_remediation: Optional[str] = None,
) -> str:
    if fixed_version and fixed_version != "N/A":
        return f"Обновить до {fixed_version}"
    if msrc_remediation and msrc_remediation != "N/A":
        return msrc_remediation[:100]
    if patch_urls:
        return "Установить патч (см. ссылку)"
    if remediation_urls:
        return "См. рекомендации вендора"
    if exploit_urls:
        return "Срочно: митигация / временное отключение"
    return "Мониторить"


def _norm_date(date_value: Any) -> str:
    if not date_value or date_value == "N/A":
        return "N/A"
    try:
        return pd.to_datetime(date_value).strftime("%Y-%m-%d 00:00:00")
    except Exception:
        return "N/A"


def _pick_published(
    nvd: NvdResult, msrc: MsrcResult, circl: CirclResult, osv: OsvResult
) -> str:
    candidates = [nvd.published, msrc.disclosure_date, circl.published, osv.published]
    for value in candidates:
        if value and value != "N/A":
            return _norm_date(value)
    return "N/A"


def _pick_cvss_score(
    nvd: NvdResult, circl: CirclResult, osv: OsvResult, min_cvss3: bool
) -> Tuple[Optional[float], str, str, Optional[float], Optional[float]]:
    def version_priority(v: str) -> int:
        if v.startswith("4"):
            return 5
        if v.startswith("3.1"):
            return 4
        if v.startswith("3.0"):
            return 3
        if v.startswith("3"):
            return 2
        if v.startswith("2"):
            return 1
        return 0

    source_pref = {"NVD": 3, "CIRCL": 2, "OSV": 1}
    candidates: List[Tuple[float, str, str, str]] = []
    for name, source_result in (("NVD", nvd), ("CIRCL", circl), ("OSV", osv)):
        if not source_result.has_data:
            continue
        ver = str(source_result.version)
        if min_cvss3 and ver.startswith("2"):
            continue
        score = source_result.base_score
        if isinstance(score, (int, float)):
            candidates.append((float(score), ver, name, source_result.severity))
    if not candidates:
        return None, "N/A", "N/A", None, None
    candidates.sort(
        key=lambda c: (version_priority(c[1]), source_pref.get(c[2], 0)),
        reverse=True,
    )
    score, ver, src, sev = candidates[0]
    source_map = {"NVD": nvd, "CIRCL": circl, "OSV": osv}
    src_obj = source_map[src]
    return (
        score,
        sev,
        ver,
        getattr(src_obj, "exploitability", None),
        getattr(src_obj, "impact", None),
    )
