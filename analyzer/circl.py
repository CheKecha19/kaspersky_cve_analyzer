# circl.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

import requests

from .cache import SqliteCache
from .config import (
    CIRCL_API_URL,
    CIRCL_LEGACY_URL,
    MAX_CIRCL_NODES,
    MAX_JSON_DEPTH,
    MAX_URLS_PER_FIELD,
    Config,
    fb_log,
)
from .http import http_get
from .severity import score_to_severity
from .traffic import source_name, traffic


@dataclass
class CirclResult:
    score_v3: Optional[float] = None
    version_v3: str = ""
    workaround: bool = False
    severity: str = "N/A"
    base_score: Optional[float] = None
    version: str = "N/A"
    has_data: bool = False
    published: str = "N/A"
    epss: Optional[float] = None
    patch_urls: Tuple[str, ...] = ()

    @classmethod
    def empty(cls) -> "CirclResult":
        return cls()


def _circl_extract_all(circl_response: dict) -> CirclResult:
    explicit_v3 = []
    has_workaround = False
    collected_scores: List[Tuple[float, str, float]] = []
    epss_values: List[float] = []
    patch_urls: List[str] = []
    seen_nodes = [0]

    version_keys = {
        "cvssV4_0": ("4.0", 4.0),
        "cvssV3_1": ("3.1", 3.1),
        "cvssV3_0": ("3.0", 3.0),
        "cvssV30": ("3.0", 3.0),
        "cvssV3": ("3.x", 3.0),
        "cvss": ("3.x", 3.0),
        "cvssV2_0": ("2.0", 2.0),
        "cvssV2": ("2.0", 2.0),
    }

    def walk(node: Any, depth: int = 0) -> None:
        nonlocal has_workaround
        if depth > MAX_JSON_DEPTH or node is None:
            return
        if seen_nodes[0] > MAX_CIRCL_NODES:
            return
        seen_nodes[0] += 1
        if isinstance(node, dict):
            if node.get("category") == "workaround":
                has_workaround = True
            for metric_key, (ver, prio) in version_keys.items():
                metric_value = node.get(metric_key)
                score = None
                if isinstance(metric_value, (int, float)):
                    score = float(metric_value)
                elif isinstance(metric_value, str):
                    try:
                        score = float(metric_value)
                    except ValueError:
                        pass
                elif isinstance(metric_value, dict):
                    inner = metric_value.get("baseScore", metric_value.get("score"))
                    if isinstance(inner, (int, float)):
                        score = float(inner)
                if score is not None:
                    if ver.startswith("3") and metric_key != "cvss":
                        explicit_v3.append((score, ver, prio))
                    collected_scores.append((score, ver, prio))
            if "baseScore" in node and isinstance(node["baseScore"], (int, float)):
                ver, prio = "3.x", 3.0
                vstr = str(node.get("version", ""))
                if vstr.startswith("4"):
                    ver, prio = "4.0", 4.0
                elif vstr.startswith("3.1"):
                    ver, prio = "3.1", 3.1
                elif vstr.startswith("3.0"):
                    ver, prio = "3.0", 3.0
                elif vstr.startswith("2"):
                    ver, prio = "2.0", 2.0
                if vstr.startswith("3"):
                    explicit_v3.append((float(node["baseScore"]), ver, prio))
                collected_scores.append((float(node["baseScore"]), ver, prio))
            epss_obj = node.get("epss")
            if isinstance(epss_obj, dict):
                p = epss_obj.get("probability")
                if isinstance(p, (int, float)):
                    epss_values.append(float(p))
                elif isinstance(p, str):
                    try:
                        epss_values.append(float(p))
                    except ValueError:
                        pass
            for k in ("epss_probability", "epssProbability", "epss_score"):
                v = node.get(k)
                if isinstance(v, (int, float)):
                    epss_values.append(float(v))
                elif isinstance(v, str):
                    try:
                        epss_values.append(float(v))
                    except ValueError:
                        pass
            url = node.get("url")
            if (
                url
                and isinstance(url, str)
                and node.get("category") in ("vendor_fix", "mitigation", "workaround")
            ):
                patch_urls.append(url)
            for v in node.values():
                walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node:
                walk(item, depth + 1)

    walk(circl_response)

    result = CirclResult()
    result.workaround = has_workaround
    if explicit_v3:
        result.score_v3, result.version_v3, _ = max(
            explicit_v3, key=lambda x: (x[2], x[0])
        )
    if collected_scores:
        collected_scores.sort(key=lambda x: (-x[2], -x[0]))
        score, ver, _ = collected_scores[0]
        result.base_score = score
        result.version = ver
        result.severity = score_to_severity(score)
        result.has_data = True
    if epss_values:
        result.epss = max(epss_values)
    if patch_urls:
        seen: set = set()
        unique: List[str] = []
        for u in patch_urls:
            if u not in seen:
                seen.add(u)
                unique.append(u)
        result.patch_urls = tuple(unique[:MAX_URLS_PER_FIELD])

    if isinstance(circl_response, dict):
        cve_meta = circl_response.get("cveMetadata") or {}
        result.published = (
            cve_meta.get("datePublished")
            or circl_response.get("published")
            or circl_response.get("datePublished")
            or circl_response.get("date_public")
            or circl_response.get("Published")
            or "N/A"
        )
    return result


def _circl_fetch(url: str, session: requests.Session, config: Config) -> Optional[dict]:
    resp = http_get(
        session,
        url,
        headers={"X-API-KEY": config.secrets.circl_api_key}
        if config.secrets.circl_api_key
        and url.startswith("https://vulnerability.circl.lu/")
        else None,
        timeout=config.http.timeout,
        retries=2,
        policy=config.http,
        logger=fb_log,
    )
    if resp is None or resp.status_code != 200:
        return None
    try:
        payload = resp.json()
        if payload and isinstance(payload, dict):
            traffic.records[source_name(url)] += 1
            return payload
        return None
    except ValueError:
        return None


def circl_lookup(
    cve_id: str,
    session: requests.Session,
    config: Config,
    cache: SqliteCache,
    bulk=None,
) -> CirclResult:
    if "CIRCL" in config.disabled_sources:
        return CirclResult()
    cached = cache.get(cve_id)
    if cached:
        traffic.hits["CIRCL"] += 1
        return CirclResult(**cached)
    if bulk is not None and cve_id in bulk:
        circl_response = bulk.pop(cve_id)
    else:
        circl_response = _circl_fetch(CIRCL_API_URL.format(cve=cve_id), session, config)
    result = _circl_extract_all(circl_response) if circl_response else CirclResult()
    if not result.has_data:
        legacy = _circl_fetch(CIRCL_LEGACY_URL.format(cve=cve_id), session, config)
        if legacy:
            legacy_result = _circl_extract_all(legacy)
            if legacy_result.has_data:
                result = legacy_result
    if result.has_data or result.published != "N/A" or result.epss is not None:
        cache.set(cve_id, result.__dict__)
    return result
