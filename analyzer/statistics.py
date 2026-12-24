# statistics.py
from __future__ import annotations

from typing import Dict, List

from .analysis import ProcessedCVE
from .indicators import ExploitSource
from .severity import _SEV_ORDER, sev_to_num


def _init_source_stats() -> Dict[str, Dict[str, int]]:
    base = {sev: 0 for sev in _SEV_ORDER}
    return {
        src: dict(base)
        for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC", "Итоговая")
    }


def _init_contribution_stats() -> Dict[str, Dict[str, int]]:
    return {
        src: {
            "raised": 0,
            "raised_vs_kaspersky": 0,
            "agreed": 0,
            "lowered": 0,
            "no_data": 0,
        }
        for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC")
    }


def _init_exploit_stats(sources: List[ExploitSource]) -> Dict[str, dict]:
    return {src.name: {"checked": 0, "found": 0, "errors": 0} for src in sources}


def _update_stats(stats: dict, result: ProcessedCVE) -> None:
    if result.nvd_empty:
        stats["nvd_empty_200"] = stats.get("nvd_empty_200", 0) + 1
    by_src = stats.setdefault("by_source", _init_source_stats())
    for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC"):
        sev = result.sources.get(src, "N/A")
        by_src[src][sev if sev in _SEV_ORDER else "N/A"] += 1
    comb = result.combined_severity
    by_src["Итоговая"][comb if comb in _SEV_ORDER else "N/A"] += 1
    sev_rank = sev_to_num(comb)
    if sev_rank == 5:
        stats["critical"] += 1
    elif sev_rank == 4:
        stats["high"] += 1
    elif sev_rank == 3:
        stats["medium"] += 1
    elif sev_rank == 2:
        stats["low"] += 1
    elif sev_rank == 1:
        stats["info"] = stats.get("info", 0) + 1
    if result.is_cisa_kev:
        stats["cisa_kev"] = stats.get("cisa_kev", 0) + 1
    prio = result.priority
    if prio in ("P1", "P2", "P3"):
        stats[f"priority_{prio}"] = stats.get(f"priority_{prio}", 0) + 1
    contrib = stats.setdefault("contribution", _init_contribution_stats())
    final_num = sev_to_num(comb)
    kaspersky_sev = result.sources.get("Kaspersky", "N/A")
    k_num = sev_to_num(kaspersky_sev)
    for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC"):
        sev = result.sources.get(src, "N/A")
        if sev == "N/A":
            contrib[src]["no_data"] += 1
            continue
        sev_numeric = sev_to_num(sev)
        if sev_numeric == final_num:
            contrib[src]["agreed"] += 1
        elif sev_numeric < final_num:
            contrib[src]["lowered"] += 1
        else:
            contrib[src]["raised"] += 1
        if src != "Kaspersky" and k_num and sev_numeric > k_num:
            contrib[src]["raised_vs_kaspersky"] += 1

    if result.exploit_details:
        exp_stats = stats.setdefault("exploit_sources", {})
        for src_name in result.exploit_details.checked:
            exp_stats.setdefault(src_name, {"checked": 0, "found": 0, "errors": 0})[
                "checked"
            ] += 1
        for src_name in result.exploit_details.found_sources:
            exp_stats.setdefault(src_name, {"checked": 0, "found": 0, "errors": 0})[
                "found"
            ] += 1
        for src_name in result.exploit_details.errors:
            exp_stats.setdefault(src_name, {"checked": 0, "found": 0, "errors": 0})[
                "errors"
            ] += 1
        if result.exploit_details.found_urls:
            stats["exploits_found_total"] = stats.get("exploits_found_total", 0) + 1

    v_used = result.cvss_version_used or "N/A"
    version_counts = stats.setdefault("cvss_versions", {})
    version_counts[v_used] = version_counts.get(v_used, 0) + 1
