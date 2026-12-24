# msrc.py
from __future__ import annotations

import random
import re
import time
from dataclasses import dataclass
from typing import List, Optional

import pandas as pd
import requests

from .cache import SqliteCache
from .config import (
    JITTER_SECONDS,
    MS_CATALOG_SEARCH,
    MSRC_CVRF_API,
    MSRC_SUG_API,
    Config,
    msrc_log,
)
from .http import http_get
from .traffic import traffic

_KB_RE = re.compile(r"KB\d+", re.IGNORECASE)
_HELP_RE = re.compile(r"/help/(\d+)", re.IGNORECASE)
_KBID_RE = re.compile(r"[?&]kbid=(\d+)", re.IGNORECASE)
_KB_PATH_RE = re.compile(r"/kb/(\d+)", re.IGNORECASE)


@dataclass
class MsrcResult:
    release_date: str = "N/A"
    kb_number: str = "N/A"
    article_url: str = "N/A"
    download_url: str = "N/A"
    product_name: str = "N/A"
    discovery_date: str = "N/A"
    disclosure_date: str = "N/A"
    first_exploit_date: str = "N/A"
    title: str = "N/A"
    msrc_cvss: Optional[float] = None
    version_v3: str = ""
    workaround: bool = False
    msrc_id: str = "N/A"
    status: str = "N/A"
    remediation_details: str = "N/A"
    kb_verified: Optional[bool] = None

    @classmethod
    def empty(cls) -> "MsrcResult":
        return cls()

    def merge_missing(self, other: "MsrcResult") -> "MsrcResult":
        for field_name in self.__dataclass_fields__:
            current = getattr(self, field_name)
            incoming = getattr(other, field_name)
            if current in (None, "N/A") and incoming not in (None, "N/A"):
                setattr(self, field_name, incoming)
        return self


def extract_kb(text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    m = _KB_RE.search(text)
    if m:
        return m.group(0).upper()
    for pat in (_HELP_RE, _KBID_RE, _KB_PATH_RE):
        m = pat.search(text)
        if m:
            return f"KB{m.group(1)}"
    return None


def verify_kb_in_catalog(
    kb: str, session: requests.Session, config: Config
) -> Optional[bool]:
    if not kb or kb in ("N/A", "См. статью") or not kb.startswith("KB"):
        return None
    url = MS_CATALOG_SEARCH.format(kb=kb)
    try:
        r = session.get(url, timeout=config.healthcheck_timeout)
        if r.status_code != 200:
            return None
        if "We did not find any results" in r.text:
            return False
        return True
    except Exception as e:
        msrc_log.debug("verify_kb '%s': %s: %s", kb, type(e).__name__, e)
        return None


def _parse_msrc_csaf(csaf_document: dict) -> MsrcResult:
    result = MsrcResult()
    doc = csaf_document.get("document") or {}
    tracking = doc.get("tracking") or {}
    result.msrc_id = tracking.get("id", "N/A")
    result.status = tracking.get("status", "N/A")
    release = doc.get("releaseDate") or tracking.get("initial_release_date") or "N/A"
    if release != "N/A":
        try:
            release = pd.to_datetime(release).strftime("%Y-%m-%d 00:00:00")
        except Exception:
            pass
    result.release_date = release
    vulns = csaf_document.get("vulnerabilities") or []
    if not vulns:
        return result
    primary_vuln = vulns[0]
    title_raw = primary_vuln.get("title")
    if isinstance(title_raw, dict):
        title_raw = title_raw.get("value") or title_raw.get("text")
    if title_raw:
        result.title = str(title_raw)

    discovery_raw = primary_vuln.get("discovery_date")
    if discovery_raw:
        try:
            result.discovery_date = pd.to_datetime(discovery_raw).strftime(
                "%Y-%m-%d 00:00:00"
            )
        except Exception:
            result.discovery_date = str(discovery_raw)

    disclosure_raw = primary_vuln.get("disclosure_date")
    if disclosure_raw:
        try:
            result.disclosure_date = pd.to_datetime(disclosure_raw).strftime(
                "%Y-%m-%d 00:00:00"
            )
        except Exception:
            result.disclosure_date = str(disclosure_raw)

    first_exploitation_dates = primary_vuln.get("first_known_exploitation_dates") or []
    if first_exploitation_dates and isinstance(first_exploitation_dates, list):
        entry = first_exploitation_dates[0]
        if isinstance(entry, dict):
            entry = entry.get("date") or entry.get("value")
        if entry:
            try:
                result.first_exploit_date = pd.to_datetime(entry).strftime(
                    "%Y-%m-%d 00:00:00"
                )
            except Exception:
                result.first_exploit_date = str(entry)

    for metric in primary_vuln.get("metrics") or []:
        content = metric.get("content") or {}
        cvss = (
            content.get("cvss_v3_1")
            or content.get("cvss_v3_0")
            or content.get("cvss_v3")
        )
        if cvss and "baseScore" in cvss:
            try:
                result.msrc_cvss = float(cvss["baseScore"])
                result.version_v3 = cvss.get("version") or "3.x"
                break
            except (ValueError, TypeError):
                pass

    for remediation in primary_vuln.get("remediations") or []:
        category = remediation.get("category", "")
        if category == "workaround":
            result.workaround = True
        details = remediation.get("details", "") or ""
        url = remediation.get("url", "") or ""
        if (
            category in ("vendor_fix", "mitigation", "workaround")
            and result.remediation_details == "N/A"
            and details
        ):
            first_line = details.strip().split("\n")[0]
            if first_line:
                result.remediation_details = first_line[:200]
        if category != "vendor_fix" and not url:
            continue
        kb = extract_kb(details) or extract_kb(url)
        if kb and result.kb_number == "N/A":
            result.kb_number = kb
            result.download_url = MS_CATALOG_SEARCH.format(kb=kb)
        if url and result.article_url == "N/A":
            result.article_url = url

    product_tree = csaf_document.get("product_tree") or {}
    branches = product_tree.get("branches") or []
    all_products: List[dict] = []

    def _collect_products(branch_list: List[dict]) -> None:
        for branch in branch_list:
            if branch.get("category") == "product":
                all_products.append(branch.get("product") or {})
            elif branch.get("branches"):
                _collect_products(branch["branches"])

    _collect_products(branches)
    for target in ("windows 11", "windows 10"):
        matched = False
        for product in all_products:
            name = product.get("name", "")
            if target in name.lower():
                result.product_name = name
                kb = extract_kb(product.get("product_id", ""))
                if kb and result.kb_number == "N/A":
                    result.kb_number = kb
                    result.download_url = MS_CATALOG_SEARCH.format(kb=kb)
                matched = True
                break
        if matched:
            break

    if result.article_url == "N/A":
        for ref in doc.get("references", []) or []:
            if ref.get("category") == "self":
                continue
            url = ref.get("url")
            if url:
                result.article_url = url
                break
    if result.kb_number == "N/A" and result.article_url != "N/A":
        result.kb_number = "См. статью"
    return result


def _parse_msrc_cvrf_legacy(cvrf_document: dict) -> MsrcResult:
    result = MsrcResult()
    doc = cvrf_document.get("Document") or {}
    tracking = doc.get("Tracking") or {}
    result.msrc_id = tracking.get("ID", "N/A")
    release = doc.get("InitialReleaseDate") or "N/A"
    if release != "N/A":
        try:
            release = pd.to_datetime(release).strftime("%Y-%m-%d 00:00:00")
        except Exception:
            pass
    result.release_date = release
    vulns = cvrf_document.get("Vulnerability") or []
    if not vulns:
        return result
    primary_vuln = vulns[0]
    title = primary_vuln.get("Title") or {}
    if isinstance(title, dict):
        title = title.get("Value")
    if title:
        result.title = str(title)
    score_sets = primary_vuln.get("CVSSScoreSets") or []
    if score_sets:
        try:
            result.msrc_cvss = float(score_sets[0].get("BaseScore"))
        except (ValueError, TypeError, KeyError):
            pass
    for remediation in primary_vuln.get("Remediations") or []:
        description = (remediation.get("Description") or {}).get("Value", "")
        url = remediation.get("URL", "")
        if description and result.remediation_details == "N/A":
            result.remediation_details = description.strip().split("\n")[0][:200]
        kb = extract_kb(description) or extract_kb(url)
        if kb and result.kb_number == "N/A":
            result.kb_number = kb
            result.download_url = MS_CATALOG_SEARCH.format(kb=kb)
        if url and result.article_url == "N/A":
            result.article_url = url
    if result.kb_number == "N/A" and result.article_url != "N/A":
        result.kb_number = "См. статью"
    return result


def _parse_msrc_sug(sug_record: dict) -> MsrcResult:
    result = MsrcResult()
    if not isinstance(sug_record, dict):
        return result
    result.msrc_id = sug_record.get("ID", "N/A")
    title = sug_record.get("Title") or sug_record.get("title")
    if title:
        result.title = str(title)
    release = (
        sug_record.get("ReleaseDate")
        or sug_record.get("PublishDate")
        or sug_record.get("releaseDate")
    )
    if release:
        try:
            result.release_date = pd.to_datetime(release).strftime("%Y-%m-%d 00:00:00")
        except Exception:
            result.release_date = str(release)
    cvss = sug_record.get("CvssScore") or sug_record.get("cvssScore")
    if isinstance(cvss, (int, float)):
        result.msrc_cvss = float(cvss)
    elif isinstance(cvss, str):
        try:
            result.msrc_cvss = float(cvss)
        except ValueError:
            pass
    articles = sug_record.get("KBArticles") or sug_record.get("kbArticles") or []
    for kb_article in articles:
        kb_raw = (
            kb_article.get("ArticleID")
            or kb_article.get("articleId")
            or kb_article.get("KBArticleID")
            or kb_article.get("kbArticleId")
            or ""
        )
        kb_str = (
            f"KB{str(kb_raw).strip()}"
            if kb_raw and not str(kb_raw).upper().startswith("KB")
            else str(kb_raw).upper()
        )
        if kb_str and result.kb_number == "N/A":
            result.kb_number = kb_str
            result.download_url = MS_CATALOG_SEARCH.format(kb=kb_str)
        art_url = (
            kb_article.get("KBArticleUrl")
            or kb_article.get("kbArticleUrl")
            or kb_article.get("Url")
        )
        if art_url and result.article_url == "N/A":
            result.article_url = art_url
        if result.kb_number != "N/A" and result.article_url != "N/A":
            break
    for product in (
        sug_record.get("AffectedProducts") or sug_record.get("affectedProducts") or []
    ):
        name = product.get("Product") or product.get("product") or product.get("Name")
        if name:
            result.product_name = str(name)
            break
    for remediation in sug_record.get("Remediations") or []:
        text = remediation.get("Description") or remediation.get("description")
        if text and result.remediation_details == "N/A":
            result.remediation_details = str(text).strip().split("\n")[0][:200]
            break
    if result.kb_number == "N/A" and result.article_url != "N/A":
        result.kb_number = "См. статью"
    return result


def msrc_lookup(
    cve_id: str, session: requests.Session, config: Config, cache: SqliteCache
) -> MsrcResult:
    if "MSRC" in config.disabled_sources:
        return MsrcResult()
    cached = cache.get(cve_id)
    if cached:
        traffic.hits["MSRC"] += 1
        return MsrcResult(**cached)
    try:
        year = int(cve_id.split("-")[1])
    except (IndexError, ValueError):
        return MsrcResult()

    time.sleep(config.msrc_delay + random.uniform(0, JITTER_SECONDS))
    result = MsrcResult.empty()

    if year >= 2017:
        url = (
            f"https://msrc.microsoft.com/csaf/advisories/{year}/"
            f"msrc_{cve_id.lower()}.json"
        )
        resp = http_get(
            session,
            url,
            timeout=config.msrc_timeout,
            retries=3,
            policy=config.http,
            logger=msrc_log,
        )
        if resp is not None and resp.status_code == 200:
            try:
                result = _parse_msrc_csaf(resp.json())
                if result != MsrcResult():
                    traffic.records["MSRC CSAF"] += 1
            except ValueError:
                pass

    if config.flags.msrc_legacy and (year < 2017 or result.kb_number == "N/A"):
        cvrf_url = MSRC_CVRF_API.format(cve=cve_id)
        cvrf_resp = http_get(
            session,
            cvrf_url,
            timeout=config.msrc_timeout,
            retries=2,
            policy=config.http,
            logger=msrc_log,
        )
        if cvrf_resp is not None and cvrf_resp.status_code == 200:
            try:
                legacy = _parse_msrc_cvrf_legacy(cvrf_resp.json())
                if legacy != MsrcResult():
                    traffic.records["MSRC CVRF"] += 1
                result.merge_missing(legacy)
            except ValueError:
                pass

    if result.kb_number == "N/A" and result.title == "N/A":
        sug_url = MSRC_SUG_API.format(cve=cve_id)
        sug_resp = http_get(
            session,
            sug_url,
            timeout=config.msrc_timeout,
            retries=2,
            policy=config.http,
            logger=msrc_log,
        )
        if sug_resp is not None and sug_resp.status_code == 200:
            try:
                sug = _parse_msrc_sug(sug_resp.json())
                if sug != MsrcResult():
                    traffic.records["MSRC SUG"] += 1
                result.merge_missing(sug)
            except ValueError:
                pass

    kb = result.kb_number
    if kb and kb not in ("N/A", "См. статью"):
        verified = verify_kb_in_catalog(kb, session, config)
        result.kb_verified = verified
        if verified is False:
            result.download_url = "KB не найден в каталоге"

    if result != MsrcResult():
        cache.set(cve_id, result.__dict__)
    return result
