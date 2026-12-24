# health.py
from __future__ import annotations

import ipaddress
import random
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

import requests
from rich import box
from rich.table import Table

from .circl import _circl_extract_all
from .config import (
    CIRCL_API_URL,
    CISA_MIN_KEV_ENTRIES,
    GITHUB_MIN_HOURLY_LIMIT,
    HC_TEST_CVE,
    MSRC_PROVIDER_META,
    OSV_API_URL,
    VULNERS_402,
    VULNERS_SEARCH_ID_API,
    Config,
    hc_log,
)
from .dashboard import _CONSOLE
from .http import create_session


@dataclass
class HealthResult:
    name: str
    ok: bool
    detail: str
    transient: bool = False
    skipped: bool = False


def _hc_probe(
    name: str,
    session: requests.Session,
    config: Config,
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[dict] = None,
    retries: int = 0,
    validator: Optional[Callable[[requests.Response], Optional[str]]] = None,
    skipped_if: Optional[Callable[[], bool]] = None,
) -> HealthResult:
    if skipped_if and skipped_if():
        return HealthResult(name, False, "пропущен", skipped=True)
    last_detail = "неизвестно"
    for attempt in range(1 + retries):
        try:
            r = session.request(
                method,
                url,
                headers=headers,
                json=json_body,
                timeout=config.healthcheck_timeout,
            )
            status = r.status_code
            if status == 429:
                if attempt < retries:
                    time.sleep(5 * (attempt + 1) + random.uniform(0, 2))
                    continue
                return HealthResult(name, False, "HTTP 429", transient=True)
            if status == 402 and name == "Vulners":
                return HealthResult(name, False, VULNERS_402)
            if status == 401:
                return HealthResult(name, False, "HTTP 401")
            if status == 403:
                return HealthResult(name, False, "HTTP 403", transient=False)
            if status != 200:
                return HealthResult(
                    name, False, f"HTTP {status}", transient=(status >= 500)
                )
            detail = validator(r) if validator else "200 OK"
            if detail is None:
                return HealthResult(name, False, "невалидный ответ")
            return HealthResult(name, True, detail)
        except Exception as e:
            last_detail = f"{type(e).__name__}: {e}"
            if attempt < retries:
                time.sleep(3)
                continue
            return HealthResult(name, False, last_detail, transient=True)
    return HealthResult(name, False, last_detail, transient=True)


def _hc_dns_nvd() -> HealthResult:
    try:
        ip_str = socket.gethostbyname("services.nvd.nist.gov")
        ip = ipaddress.ip_address(ip_str)
        suspicious = ip.is_private or ip.is_loopback or ip.is_unspecified
        return HealthResult(
            "DNS NVD",
            not suspicious,
            f"services.nvd.nist.gov → {ip_str}"
            + (" [подозрительно, синкхол?]" if suspicious else ""),
            transient=suspicious,
        )
    except Exception as e:
        return HealthResult(
            "DNS NVD", False, f"{type(e).__name__}: {e}", transient=True
        )


def _validate_nvd(r: requests.Response) -> Optional[str]:
    d = r.json()
    if d.get("totalResults", 0) < 1 or not d.get("vulnerabilities"):
        return None
    return f"200 OK, {HC_TEST_CVE} найден"


def _validate_osv(r: requests.Response) -> Optional[str]:
    if not r.json().get("id"):
        return None
    return "200 OK"


def _validate_circl(r: requests.Response) -> Optional[str]:
    raw = r.json()
    if isinstance(raw.get("data"), list):
        raw = (raw["data"][0].get("vulnerability") or {}) if raw["data"] else {}
    result = _circl_extract_all(raw)
    if not result.has_data:
        return None
    return f"200 OK, CVSS={result.base_score} ({result.version}), quota/min={r.headers.get('X-RateLimit-Limit', '?')}"


def _validate_cisa(r: requests.Response) -> Optional[str]:
    cnt = len(r.json().get("vulnerabilities", []))
    if cnt < CISA_MIN_KEV_ENTRIES:
        return None
    return f"200 OK, {cnt} записей"


def _validate_msrc(r: requests.Response) -> Optional[str]:
    d = r.json()
    dists = d.get("distributions", [])
    if not dists:
        return None
    return f"200 OK, {len(dists)} endpoints, updated={d.get('last_updated', '?')}"


def _validate_github(r: requests.Response) -> Optional[str]:
    core = r.json().get("resources", {}).get("core", {})
    limit = core.get("limit", 0)
    remain = core.get("remaining", 0)
    if limit < GITHUB_MIN_HOURLY_LIMIT:
        return None
    return f"200 OK, {remain}/{limit}"


def _hc_nvd(session, config):
    return _hc_probe(
        "NVD",
        session,
        config,
        f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds={HC_TEST_CVE}",
        headers=(
            {"apiKey": config.secrets.nvd_api_key}
            if config.secrets.nvd_api_key
            else None
        ),
        validator=_validate_nvd,
    )


def _hc_osv(session, config):
    return _hc_probe(
        "OSV",
        session,
        config,
        OSV_API_URL.format(cve=HC_TEST_CVE),
        validator=_validate_osv,
    )


def _hc_circl(session, config):
    return _hc_probe(
        "CIRCL",
        session,
        config,
        "https://vulnerability.circl.lu/api/vulnerability/bulk",
        method="POST",
        json_body={"ids": [HC_TEST_CVE]},
        headers={"X-API-KEY": config.secrets.circl_api_key}
        if config.secrets.circl_api_key
        else None,
        retries=2,
        validator=_validate_circl,
    )


def _hc_cisa(session, config):
    from .kev import load_cisa_kev

    count = len(load_cisa_kev(session, config))
    return HealthResult("CISA", count > 0, f"{count} записей KEV")


def _hc_msrc(session, config):
    return _hc_probe(
        "MSRC", session, config, MSRC_PROVIDER_META, validator=_validate_msrc
    )


def _hc_github(session, config):
    return _hc_probe(
        "GitHub",
        session,
        config,
        "https://api.github.com/rate_limit",
        headers={
            "Authorization": f"Bearer {config.secrets.github_token}",
            "Accept": "application/vnd.github+json",
        },
        validator=_validate_github,
        skipped_if=lambda: not config.secrets.github_token,
    )


def _hc_exploitdb(session, config):
    return _hc_probe(
        "ExploitDB",
        session,
        config,
        f"https://www.exploit-db.com/search?cve={HC_TEST_CVE}",
        retries=1,
    )


def _hc_packetstorm(session, config):
    return _hc_probe(
        "PacketStorm",
        session,
        config,
        f"https://packetstormsecurity.com/search/?q={HC_TEST_CVE}",
    )


def _hc_vulners(session, config):
    def _validate(r):
        data = r.json()
        if data.get("result") != "OK":
            return None
        cnt = len(data.get("data", {}).get("documents") or data.get("data", {}).get("search") or [])
        return f"200 OK, найдено {cnt} записей"

    return _hc_probe(
        "Vulners",
        session,
        config,
        VULNERS_SEARCH_ID_API,
        method="POST",
        headers={
            "X-Api-Key": config.secrets.vulners_api_key,
            "Content-Type": "application/json",
        },
        json_body={"id": HC_TEST_CVE, "references": False},
        validator=_validate,
        skipped_if=lambda: not config.secrets.vulners_api_key,
    )


def _hc_0day(session, config):
    return _hc_probe("0day", session, config, "https://0day.today/")


def run_healthcheck(config: Config) -> Dict[str, HealthResult]:
    if config.skip_healthcheck:
        hc_log.info("Healthcheck пропущен")
        _CONSOLE.print("[yellow]Healthcheck пропущен[/yellow]")
        return {}
    _CONSOLE.rule("[bold cyan]HEALTHCHECK: проверка внешних источников[/bold cyan]")
    hc_log.info("Запуск healthcheck")
    session = create_session(insecure=config.insecure)
    try:
        tasks: List[Tuple[str, Callable]] = [("DNS NVD", _hc_dns_nvd)]
        if "NVD" not in config.disabled_sources:
            tasks.append(("NVD", lambda: _hc_nvd(session, config)))
        if config.flags.osv and "OSV" not in config.disabled_sources:
            tasks.append(("OSV", lambda: _hc_osv(session, config)))
        if config.flags.circl and "CIRCL" not in config.disabled_sources:
            tasks.append(("CIRCL", lambda: _hc_circl(session, config)))
        if config.flags.cisa and "CISA" not in config.disabled_sources:
            tasks.append(("CISA", lambda: _hc_cisa(session, config)))
        if "MSRC" not in config.disabled_sources:
            tasks.append(("MSRC", lambda: _hc_msrc(session, config)))
        if "Vulners" not in config.disabled_sources:
            tasks.append(("Vulners", lambda: _hc_vulners(session, config)))
        if config.flags.exploit_check:
            if "GitHub" not in config.disabled_sources:
                tasks.append(("GitHub", lambda: _hc_github(session, config)))
            if "ExploitDB" not in config.disabled_sources:
                tasks.append(("ExploitDB", lambda: _hc_exploitdb(session, config)))
            if "PacketStorm" not in config.disabled_sources:
                tasks.append(("PacketStorm", lambda: _hc_packetstorm(session, config)))
            if config.flags.enable_0day and "0day" not in config.disabled_sources:
                tasks.append(("0day", lambda: _hc_0day(session, config)))

        results: Dict[str, HealthResult] = {}
        with ThreadPoolExecutor(max_workers=min(len(tasks), 10)) as ex:
            future_map = {ex.submit(fn): name for name, fn in tasks}
            for fut in as_completed(future_map):
                try:
                    res = fut.result()
                except Exception as e:
                    name = future_map[fut]
                    res = HealthResult(name, False, f"{type(e).__name__}: {e}")
                results[res.name] = res
    finally:
        session.close()

    ordered = [results[n] for n, _ in tasks if n in results]
    table = Table(
        title="[bold]Доступность источников[/bold]",
        box=box.SIMPLE_HEAVY,
        header_style="bold white on grey23",
        title_style="bold cyan",
    )
    table.add_column("Источник", style="bold", min_width=14)
    table.add_column("Статус", justify="center", min_width=10)
    table.add_column("Детали", min_width=50)
    n_ok = 0
    for r in ordered:
        if r.ok:
            table.add_row(r.name, "[bold green]OK[/bold green]", r.detail)
            n_ok += 1
        elif r.transient:
            table.add_row(
                r.name,
                "[bold yellow]WARN[/bold yellow]",
                r.detail + "  [dim](времен., не отключаем)[/dim]",
            )
        elif r.skipped:
            table.add_row(
                r.name, "[grey62]SKIP[/grey62]", r.detail + "  [dim](опционально)[/dim]"
            )
        else:
            table.add_row(r.name, "[bold red]FAIL[/bold red]", r.detail)
    _CONSOLE.print(table)

    disabled = set(config.disabled_sources)
    if not config.force_all:
        name_to_source = {
            "DNS": "NVD",
            "DNS NVD": "NVD",
            "NVD": "NVD",
            "OSV": "OSV",
            "CIRCL": "CIRCL",
            "CISA": "CISA",
            "MSRC": "MSRC",
            "GitHub": "GitHub",
            "ExploitDB": "ExploitDB",
            "PacketStorm": "PacketStorm",
            "Vulners": "Vulners",
            "0day": "0day",
        }
        for r in ordered:
            if r.ok:
                continue
            src = name_to_source.get(r.name)
            if not src:
                continue
            if r.skipped:
                disabled.add(src)
                hc_log.info("Источник '%s' пропущен: %s", src, r.detail)
            elif r.transient:
                hc_log.warning(
                    "Источник '%s' временно недоступен (%s) — не отключаем",
                    src,
                    r.detail,
                )
            else:
                disabled.add(src)
                hc_log.warning(
                    "Источник '%s' недоступен (%s) — отключаем", src, r.detail
                )
    config.disabled_sources = disabled
    if disabled:
        _CONSOLE.print(
            f"[yellow]Отключены:[/yellow] [bold]{', '.join(sorted(disabled))}[/bold]"
        )
    elif n_ok < len(ordered):
        _CONSOLE.print(
            f"[yellow]Проверок без замечаний: {n_ok}/{len(ordered)}[/yellow]"
        )
    else:
        _CONSOLE.print(f"[green]Все источники доступны ({n_ok}/{len(ordered)})[/green]")
    return results
