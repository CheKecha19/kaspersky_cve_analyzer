# indicators.py
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

import requests

from .config import VULNERS_402, VULNERS_SEARCH_API, Config, exp_log
from .http import SourceHealth


@dataclass
class ExploitSource:
    name: str
    url_template: str
    predicate: Callable[[requests.Response, str], List[str]]
    headers: Optional[Dict[str, str]] = None
    method: str = "GET"
    payload_builder: Optional[Callable[[str], dict]] = None


def _pred_exploitdb(response: requests.Response, cve_id: str) -> List[str]:
    return [
        f"https://www.exploit-db.com{m.group(1)}"
        for m in re.finditer(r'href="(/exploits/\d+)"', response.text)
    ][:3]


def _pred_packetstorm(response: requests.Response, cve_id: str) -> List[str]:
    return [
        m.group(1)
        for m in re.finditer(
            r'href="(https?://packetstormsecurity\.com/files/\d+/[^"#?]+)"',
            response.text,
        )
    ][:3]


def _pred_0day(response: requests.Response, cve_id: str) -> List[str]:
    return [
        m.group(1)
        for m in re.finditer(
            r'href="(https?://0day\.today/exploit/[^"]+)"', response.text
        )
    ][:3]


def _pred_github_api(response: requests.Response, cve_id: str) -> List[str]:
    urls: List[str] = []
    try:
        for item in (response.json().get("items") or [])[:3]:
            u = item.get("html_url")
            if u:
                urls.append(u)
    except Exception:
        pass
    return urls


def _pred_vulners(response: requests.Response, cve_id: str) -> List[str]:
    urls: List[str] = []
    try:
        data = response.json()
    except Exception:
        return urls
    if data.get("result") != "OK":
        return urls
    items = data.get("data", {}).get("search") or []
    for search_hit in items[:10]:
        record_source = search_hit.get("_source") or {}
        record_type = (record_source.get("type") or "").lower()
        if record_type not in ("exploit", "poc", "metasploit", "poc-exploit"):
            continue
        vulners_id = record_source.get("id") or ""
        if not vulners_id:
            continue
        urls.append(f"https://vulners.com/{vulners_id}")
        if len(urls) >= 3:
            break
    return urls


def _vulners_payload(cve_id: str) -> dict:
    return {
        "query": f"cvelist:{cve_id}",
        "skip": 0,
        "size": 10,
        "fields": ["id", "title", "type", "published", "cvelist"],
    }


def build_exploit_sources(config: Config) -> List[ExploitSource]:
    gh_headers = None
    if config.secrets.github_token:
        gh_headers = {
            "Authorization": f"Bearer {config.secrets.github_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
    sources: List[ExploitSource] = []
    if "ExploitDB" not in config.disabled_sources:
        sources.append(
            ExploitSource(
                "exploit-db.com",
                "https://www.exploit-db.com/search?cve={cve}",
                _pred_exploitdb,
            )
        )
    if "PacketStorm" not in config.disabled_sources:
        sources.append(
            ExploitSource(
                "packetstormsecurity.com",
                "https://packetstormsecurity.com/search/?q={cve}",
                _pred_packetstorm,
            )
        )
    if "GitHub" not in config.disabled_sources and gh_headers:
        sources.append(
            ExploitSource(
                "github.com (repos)",
                "https://api.github.com/search/repositories?q={cve}+exploit",
                _pred_github_api,
                headers=gh_headers,
            )
        )
        sources.append(
            ExploitSource(
                "nuclei-templates",
                (
                    "https://api.github.com/search/code?q="
                    "{cve}+repo:projectdiscovery/nuclei-templates"
                ),
                _pred_github_api,
                headers=gh_headers,
            )
        )
        sources.append(
            ExploitSource(
                "metasploit",
                (
                    "https://api.github.com/search/code?q="
                    "{cve}+repo:rapid7/metasploit-framework"
                ),
                _pred_github_api,
                headers=gh_headers,
            )
        )
    if "Vulners" not in config.disabled_sources and config.secrets.vulners_api_key:
        sources.append(
            ExploitSource(
                "vulners.com",
                VULNERS_SEARCH_API,
                _pred_vulners,
                headers={
                    "X-Api-Key": config.secrets.vulners_api_key,
                    "Content-Type": "application/json",
                },
                method="POST",
                payload_builder=_vulners_payload,
            )
        )
    if config.flags.enable_0day and "0day" not in config.disabled_sources:
        sources.append(
            ExploitSource(
                "0day.today",
                "https://0day.today/search?search_request={cve}",
                _pred_0day,
            )
        )
    return sources


def _check_one_source(
    source: ExploitSource, cve_id: str, session: requests.Session, config: Config
) -> Tuple[List[str], Optional[str]]:
    url = source.url_template.format(cve=cve_id)
    try:
        if source.method == "POST":
            payload = source.payload_builder(cve_id) if source.payload_builder else {}
            resp = session.post(
                url,
                json=payload,
                timeout=config.exploit_timeout,
                headers=source.headers,
            )
        else:
            resp = session.get(
                url, timeout=config.exploit_timeout, headers=source.headers
            )
    except requests.exceptions.RequestException as e:
        return [], type(e).__name__
    if resp.status_code in (401, 403) and "github.com" in source.name:
        return [], "auth"
    if resp.status_code in (401, 403) and source.name == "vulners.com":
        return [], "auth"
    if resp.status_code != 200:
        return [], f"http_{resp.status_code}"
    try:
        urls = source.predicate(resp, cve_id)
    except Exception:
        return [], "parse"
    return urls, None


def check_exploits(
    cve_id: str,
    session: requests.Session,
    config: Config,
    sources: List[ExploitSource],
    health: SourceHealth,
) -> dict:
    found_urls: Dict[str, List[str]] = {}
    checked: List[str] = []
    errors: List[str] = []
    active = [
        s
        for s in sources
        if health.is_enabled(s.name)
        and not (s.name == "vulners.com" and "Vulners" in config.disabled_sources)
    ]
    if not active:
        return {
            "text": "Все источники эксплойтов выключены",
            "found_sources": [],
            "found_urls": [],
            "checked": [],
            "errors": [],
        }
    with ThreadPoolExecutor(max_workers=min(len(active), 8)) as ex:
        futures = {
            ex.submit(_check_one_source, src, cve_id, session, config): src
            for src in active
        }
        for fut in as_completed(futures):
            source = futures[fut]
            checked.append(source.name)
            try:
                urls, error = fut.result()
            except Exception:
                health.failure(source.name)
                errors.append(source.name)
                continue
            if error:
                if source.name == "vulners.com" and error == "http_402":
                    config.disabled_sources.add("Vulners")
                    exp_log.warning(
                        "Vulners: %s. Источник отключён до конца запуска.", VULNERS_402
                    )
                health.failure(source.name)
                errors.append(source.name)
                continue
            if urls:
                found_urls[source.name] = urls
            health.success(source.name)

    all_links: List[str] = []
    for src_name, urls in found_urls.items():
        for u in urls[:3]:
            all_links.append(f"[{src_name}] {u}")
    text = (
        f"Найдено в {len(found_urls)} источниках: {', '.join(found_urls.keys())}"
        if found_urls
        else "Не найдено подтверждений о наличии публичных эксплойтов"
    )
    return {
        "text": text,
        "found_sources": list(found_urls.keys()),
        "found_urls": all_links,
        "checked": checked,
        "errors": errors,
    }
