# kev.py
from __future__ import annotations

from typing import Dict

import requests

from .cache import SqliteCache
from .config import CISA_CACHE_DB, CISA_KEV_URL, CISA_MIN_KEV_ENTRIES, Config, cisa_log
from .http import http_get
from .traffic import traffic


def load_cisa_kev(session: requests.Session, config: Config) -> Dict[str, dict]:
    if not config.flags.cisa or "CISA" in config.disabled_sources:
        return {}
    cache = SqliteCache(CISA_CACHE_DB, config.cache.cisa_ttl)
    try:
        cached = cache.get("_kev_index")
        if cached is not None:
            cisa_log.info("CISA KEV из кэша")
            traffic.hits["CISA KEV"] += 1
            return cached
        index = download_kev(session, config)
        if index:
            traffic.records["CISA KEV"] += len(index)
            cache.set("_kev_index", index)
        return index
    finally:
        cache.close()


def download_kev(session, config):
    cisa_log.info("Скачивание CISA KEV...")
    mirror = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
    for url in (CISA_KEV_URL, mirror):
        resp = http_get(
            session,
            url,
            timeout=config.cisa_timeout,
            retries=2,
            policy=config.http,
            logger=cisa_log,
        )
        if resp is None or resp.status_code != 200:
            continue
        try:
            payload = resp.json()
            if (
                isinstance(payload, dict)
                and len(payload.get("vulnerabilities") or []) >= CISA_MIN_KEV_ENTRIES
            ):
                cisa_log.info("KEV загружен из %s", url)
                break
        except (ValueError, TypeError):
            continue
    else:
        cisa_log.error("CISA KEV недоступен")
        return {}
    index: Dict[str, dict] = {}
    for v in payload.get("vulnerabilities", []):
        cve = v.get("cveID")
        if not cve:
            continue
        index[cve] = {
            "due_date": v.get("dueDate", "N/A"),
            "required_action": v.get("requiredAction", "N/A"),
            "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
        }
    return index
