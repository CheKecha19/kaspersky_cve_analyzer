# nvd.py
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from .config import MAX_URLS_PER_FIELD
from .severity import score_to_severity


@dataclass
class NvdResult:
    base_score: Optional[float] = None
    version: str = "N/A"
    severity: str = "N/A"
    published: str = "N/A"
    has_data: bool = False
    exploitability: Optional[float] = None
    impact: Optional[float] = None
    tags: Tuple[str, ...] = ()
    patch_urls: Tuple[str, ...] = ()
    error: Optional[str] = None
    empty_200: bool = False

    @classmethod
    def empty(cls) -> "NvdResult":
        return cls()


def parse_nvd_payload(payload: dict) -> NvdResult:
    result = NvdResult()
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return result
    cve = vulns[0].get("cve", {})
    result.published = cve.get("published", "N/A")
    metrics = cve.get("metrics") or {}
    for key, fallback_version in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        if key in metrics and metrics[key]:
            try:
                primary_metric = metrics[key][0]
                cvss_data = primary_metric["cvssData"]
                score = cvss_data["baseScore"]
                result.base_score = float(score)
                result.version = cvss_data.get("version", fallback_version)
                result.severity = score_to_severity(score)
                result.has_data = True
                result.exploitability = primary_metric.get(
                    "exploitabilityScore"
                ) or cvss_data.get("exploitabilityScore")
                result.impact = primary_metric.get("impactScore") or cvss_data.get(
                    "impactScore"
                )
                break
            except (KeyError, IndexError, TypeError):
                continue
    tags_set: set = set()
    patch_urls: List[str] = []
    for ref in cve.get("references", []) or []:
        for tag in ref.get("tags") or []:
            tags_set.add(str(tag))
        if "Patch" in (ref.get("tags") or []):
            url = ref.get("url")
            if url:
                patch_urls.append(url)
    result.tags = tuple(sorted(tags_set))
    result.patch_urls = tuple(patch_urls[:MAX_URLS_PER_FIELD])
    return result
