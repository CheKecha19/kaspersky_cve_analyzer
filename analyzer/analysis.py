# analysis.py
from __future__ import annotations

import random
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional

import requests

from .batches import MetadataBatch
from .cache import SqliteCache
from .circl import CirclResult, circl_lookup
from .config import JITTER_SECONDS, Config, exp_log, msrc_log
from .detail import HEADERS, Col
from .http import SourceHealth
from .indicators import ExploitSource, check_exploits
from .msrc import MsrcResult, msrc_lookup
from .nvd import NvdResult
from .osv import OsvResult, osv_lookup
from .scoring import (
    _compute_action,
    _compute_needs_attention,
    _compute_priority,
    _pick_cvss_score,
    _pick_published,
)
from .severity import highest_severity, score_to_severity
from .summary import summary_row


@dataclass
class SourceData:
    nvd: NvdResult
    osv: OsvResult
    circl: CirclResult
    msrc: MsrcResult
    vulners: dict


@dataclass
class ExploitData:
    text: str
    found_sources: List[str]
    found_urls: List[str]
    checked: List[str]
    errors: List[str]


@dataclass
class DerivedMetrics:
    combined_sev: str
    cvss_score: Optional[float]
    cvss_version: str
    cvss_severity: str
    exploitability: Optional[float]
    impact: Optional[float]
    epss: Optional[float]
    priority: str
    needs_attention: str
    action: str
    has_exploit: bool
    is_kev: bool


@dataclass
class ProcessedCVE:
    row: List[Any]
    sources: Dict[str, str]
    combined_severity: str
    error_tag: Optional[str]
    is_cisa_kev: bool
    nvd_empty: bool
    exploit_details: Optional[ExploitData]
    cvss_version_used: str
    priority: str
    summary: list


def gather_sources(
    cve_id: str,
    meta: dict,
    ctx: "RunContext",
) -> SourceData:
    config = ctx.config
    nvd = ctx.batch.nvd[cve_id]
    osv = (
        osv_lookup(cve_id, ctx.session, config, ctx.osv_cache)
        if config.flags.osv
        else OsvResult()
    )
    circl = (
        circl_lookup(cve_id, ctx.session, config, ctx.circl_cache, ctx.batch.circl)
        if config.flags.circl
        else CirclResult()
    )

    vulners_data = ctx.batch.vulners.get(cve_id, {})
    msrc = MsrcResult()
    if meta.get("is_microsoft", False) and "MSRC" not in config.disabled_sources:
        try:
            msrc = msrc_lookup(cve_id, ctx.session, config, ctx.msrc_cache)
        except Exception as e:
            msrc_log.error("%s: MSRC упал — %s", cve_id, e)

    if nvd.error in ("network", "429", "http"):
        ctx.source_health.failure("NVD")
    elif nvd.error is None:
        ctx.source_health.success("NVD")

    return SourceData(nvd=nvd, osv=osv, circl=circl, msrc=msrc, vulners=vulners_data)


def gather_exploits(
    cve_id: str, sources: SourceData, ctx: "RunContext"
) -> Optional[ExploitData]:
    config = ctx.config
    if not config.flags.exploit_check or not ctx.exploit_sources:
        return None
    time.sleep(config.exploit_delay + random.uniform(0, JITTER_SECONDS))
    try:
        details = check_exploits(
            cve_id, ctx.session, config, ctx.exploit_sources, ctx.source_health
        )
    except Exception as e:
        exp_log.error("%s: exploit упал — %s", cve_id, e)
        return ExploitData(
            text="Ошибка проверки",
            found_sources=[],
            found_urls=[],
            checked=[],
            errors=[],
        )

    vulners_refs = sources.vulners.get("exploit_refs") or []
    if vulners_refs:
        existing = set(details.get("found_urls", []))
        added = False
        for ref in vulners_refs:
            line = f"[vulners.com] {ref}"
            if line not in existing:
                details["found_urls"].append(line)
                added = True
        if added:
            sources_set = set(details.get("found_sources", []))
            sources_set.add("vulners.com")
            details["found_sources"] = list(sources_set)
            details["text"] = (
                f"Найдено в {len(details['found_sources'])} источниках: "
                f"{', '.join(details['found_sources'])}"
            )
    return ExploitData(
        text=details.get("text", ""),
        found_sources=list(details.get("found_sources", [])),
        found_urls=list(details.get("found_urls", [])),
        checked=list(details.get("checked", [])),
        errors=list(details.get("errors", [])),
    )


def gather_kev(cve_id: str, sources: SourceData, ctx: "RunContext") -> Optional[dict]:
    kev = ctx.cisa_kev.get(cve_id) if ctx.cisa_kev else None
    if not kev and sources.vulners.get("cisa_kev"):
        kev = {
            "due_date": "N/A",
            "required_action": "N/A",
            "ransomware": "Unknown",
            "_source": "vulners",
        }
    return kev


def derive_metrics(
    sources: SourceData,
    exploit: Optional[ExploitData],
    kev: Optional[dict],
    meta: dict,
    config: Config,
) -> DerivedMetrics:
    kaspersky_sev = meta.get("kaspersky_severity", "N/A")

    cvss_sevs = [
        r.severity
        for r in (sources.nvd, sources.osv, sources.circl)
        if r.has_data and r.severity not in (None, "N/A")
    ]
    combined_sev = (
        highest_severity(*cvss_sevs)
        if cvss_sevs
        else (kaspersky_sev if kaspersky_sev != "N/A" else "N/A")
    )

    cvss_score, cvss_severity, cvss_ver, exploitability, impact = _pick_cvss_score(
        sources.nvd, sources.circl, sources.osv, config.flags.min_cvss3
    )

    if not isinstance(cvss_score, (int, float)):
        vulners_cvss = sources.vulners.get("cvss_score")
        if isinstance(vulners_cvss, (int, float)):
            cvss_score = float(vulners_cvss)
            cvss_ver = "vulners"
            cvss_severity = score_to_severity(cvss_score)
            if combined_sev == "N/A":
                combined_sev = cvss_severity

    epss = sources.circl.epss
    if epss is None and sources.vulners.get("epss") is not None:
        epss = sources.vulners["epss"]
    if isinstance(epss, (int, float)) and epss > 1.0:
        epss = epss / 100.0

    has_exploit = (
        bool(exploit and exploit.found_urls)
        or "Exploit" in sources.nvd.tags
        or bool(sources.vulners.get("exploit_refs"))
    )
    is_kev = bool(kev)
    priority = _compute_priority(combined_sev, is_kev, epss, has_exploit)
    needs_attention = _compute_needs_attention(combined_sev, is_kev, epss, has_exploit)
    action = _compute_action(
        sources.osv.fixed,
        list(sources.nvd.patch_urls),
        list(sources.circl.patch_urls),
        exploit.found_urls if exploit else [],
        msrc_remediation=sources.msrc.remediation_details,
    )
    return DerivedMetrics(
        combined_sev=combined_sev,
        cvss_score=cvss_score,
        cvss_version=cvss_ver,
        cvss_severity=cvss_severity,
        exploitability=exploitability,
        impact=impact,
        epss=epss,
        priority=priority,
        needs_attention=needs_attention,
        action=action,
        has_exploit=has_exploit,
        is_kev=is_kev,
    )


def build_row(
    cve_id: str,
    meta: dict,
    sources: SourceData,
    exploit: Optional[ExploitData],
    kev: Optional[dict],
    derived: DerivedMetrics,
) -> List[Any]:
    devices = ", ".join(sorted(meta.get("devices", set())))
    apps = ", ".join(sorted(meta.get("applications", set())))
    kaspersky_sev_raw = meta.get(
        "kaspersky_severity_raw", meta.get("kaspersky_severity", "N/A")
    )

    nvd_score_cell = (
        sources.nvd.base_score
        if isinstance(sources.nvd.base_score, (int, float))
        else "N/A"
    )
    msrc_cvss_cell = (
        sources.msrc.msrc_cvss
        if isinstance(sources.msrc.msrc_cvss, (int, float))
        else "N/A"
    )
    cvss_score_cell = (
        derived.cvss_score if isinstance(derived.cvss_score, (int, float)) else "N/A"
    )
    expl_cell = (
        derived.exploitability
        if isinstance(derived.exploitability, (int, float))
        else "N/A"
    )
    impact_cell = derived.impact if isinstance(derived.impact, (int, float)) else "N/A"
    epss_cell = (
        f"{derived.epss:.3f}" if isinstance(derived.epss, (int, float)) else "N/A"
    )

    exploit_info = "Проверка отключена"
    exploit_links_str = ""
    if exploit:
        exploit_info = exploit.text
        if exploit.found_urls:
            exploit_links_str = "\n".join(exploit.found_urls)

    nvd_tags = sources.nvd.tags
    if nvd_tags:
        if "Exploit" in nvd_tags:
            exploit_info = f"{exploit_info} · NVD: Exploit"
        elif "Patch" in nvd_tags:
            exploit_info = f"{exploit_info} · NVD: Patch"

    patch_urls = [f"[NVD] {u}" for u in sources.nvd.patch_urls]
    patch_urls += [f"[CIRCL] {u}" for u in sources.circl.patch_urls]
    patch_urls_str = "\n".join(patch_urls[:6])

    kev_flag = "Да" if kev else "Нет"
    cisa_due = kev.get("due_date", "N/A") if kev else "N/A"
    cisa_action = kev.get("required_action", "N/A") if kev else "N/A"
    ransomware = kev.get("ransomware", "Unknown") if kev else "—"

    sources_with_data: List[str] = []
    if meta.get("kaspersky_severity", "N/A") != "N/A":
        sources_with_data.append("Kaspersky")
    if sources.nvd.has_data:
        sources_with_data.append("NVD")
    if sources.osv.has_data:
        sources_with_data.append("OSV")
    if sources.circl.has_data:
        sources_with_data.append("CIRCL")
    if sources.msrc.kb_number not in (None, "N/A"):
        sources_with_data.append("MSRC")
    if (
        isinstance(sources.vulners.get("cvss_score"), (int, float))
        or sources.vulners.get("epss") is not None
    ):
        sources_with_data.append("Vulners")
    sources_str = ", ".join(sources_with_data) if sources_with_data else "—"

    osv_package = sources.osv.package if sources.osv.has_data else "N/A"
    osv_introduced = sources.osv.introduced if sources.osv.has_data else "N/A"
    osv_fixed = sources.osv.fixed if sources.osv.has_data else "N/A"

    today = datetime.now().strftime("%Y-%m-%d 00:00:00")

    row: List[Any] = [None] * len(HEADERS)
    row[Col.HOST] = devices
    row[Col.CVE] = cve_id
    row[Col.TITLE] = sources.msrc.title
    row[Col.PUBLISHED] = _pick_published(
        sources.nvd, sources.msrc, sources.circl, sources.osv
    )
    row[Col.DISCOVERED_BY_VENDOR] = sources.msrc.discovery_date
    row[Col.FIRST_EXPLOIT_MSRC] = sources.msrc.first_exploit_date
    row[Col.KASPERSKY] = kaspersky_sev_raw
    row[Col.NVD_SCORE] = nvd_score_cell
    row[Col.NVD_SEVERITY] = sources.nvd.severity
    row[Col.MSRC_CVSS] = msrc_cvss_cell
    row[Col.EXPLOITABILITY] = expl_cell
    row[Col.IMPACT] = impact_cell
    row[Col.OSV_SEVERITY] = sources.osv.severity
    row[Col.CIRCL_SEVERITY] = sources.circl.severity
    row[Col.CVSS_SCORE] = cvss_score_cell
    row[Col.COMBINED_SEVERITY] = derived.combined_sev
    row[Col.EPSS] = epss_cell
    row[Col.PRIORITY] = derived.priority
    row[Col.NEEDS_ATTENTION] = derived.needs_attention
    row[Col.ACTION] = derived.action
    row[Col.DATA_SOURCES] = sources_str
    row[Col.AFFECTED_PACKAGE] = osv_package
    row[Col.VULNERABLE_FROM] = osv_introduced
    row[Col.FIXED_IN] = osv_fixed
    row[Col.EXPLOIT_PRESENCE] = exploit_info
    row[Col.EXPLOIT_LINKS] = exploit_links_str
    row[Col.PATCH_LINKS] = patch_urls_str
    row[Col.CISA_KEV] = kev_flag
    row[Col.CISA_DUE_DATE] = cisa_due
    row[Col.CISA_REQUIRED_ACTION] = cisa_action
    row[Col.RANSOMWARE] = ransomware
    row[Col.MSRC_DATE] = sources.msrc.release_date
    row[Col.MSRC_KB] = sources.msrc.kb_number
    row[Col.MSRC_ARTICLE] = sources.msrc.article_url
    row[Col.MSRC_DOWNLOAD] = sources.msrc.download_url
    row[Col.MSRC_PRODUCT] = sources.msrc.product_name
    row[Col.MSRC_ID] = sources.msrc.msrc_id
    row[Col.MSRC_STATUS] = sources.msrc.status
    row[Col.DETECTION_DATE] = today
    row[Col.REMEDIATION_DATE] = ""
    row[Col.COMMENT] = apps
    return row


def process_one_cve(cve_id: str, meta: dict, ctx: "RunContext") -> ProcessedCVE:
    sources = gather_sources(cve_id, meta, ctx)
    exploit = gather_exploits(cve_id, sources, ctx)
    kev = gather_kev(cve_id, sources, ctx)
    return assemble_cve(cve_id, meta, ctx.config, sources, exploit, kev)


def assemble_cve(cve_id, meta, config, sources, exploit, kev):
    derived = derive_metrics(sources, exploit, kev, meta, config)
    row = build_row(cve_id, meta, sources, exploit, kev, derived)
    return ProcessedCVE(
        row=row,
        summary=summary_row(row, sources, exploit, derived),
        sources={
            "Kaspersky": meta.get("kaspersky_severity", "N/A"),
            "NVD": sources.nvd.severity,
            "OSV": sources.osv.severity,
            "CIRCL": sources.circl.severity,
            "MSRC": (
                score_to_severity(sources.msrc.msrc_cvss)
                if isinstance(sources.msrc.msrc_cvss, (int, float))
                else "N/A"
            ),
        },
        combined_severity=derived.combined_sev,
        error_tag=sources.nvd.error,
        is_cisa_kev=derived.is_kev,
        nvd_empty=sources.nvd.empty_200,
        exploit_details=exploit,
        cvss_version_used=derived.cvss_version,
        priority=derived.priority,
    )


# =========================================================================
# 16. Контекст
# =========================================================================
@dataclass
class RunContext:
    config: Config
    session: requests.Session
    nvd_cache: SqliteCache
    osv_cache: SqliteCache
    circl_cache: SqliteCache
    msrc_cache: SqliteCache
    progress_db: SqliteCache
    exploit_sources: List[ExploitSource]
    source_health: SourceHealth
    batch: MetadataBatch
    cisa_kev: Dict[str, dict]
