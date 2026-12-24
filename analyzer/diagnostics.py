# diagnostics.py
from __future__ import annotations

import os
import socket

from rich import box
from rich.panel import Panel
from rich.table import Table

from .circl import _circl_extract_all
from .config import (
    CIRCL_API_URL,
    CISA_KEV_URL,
    HC_MSRC_CVE,
    HC_TEST_CVE,
    MSRC_PROVIDER_META,
    MSRC_SUG_API,
    OSV_API_URL,
    VULNERS_402,
    VULNERS_SEARCH_API,
    _fingerprint,
    _load_secret,
)
from .dashboard import _CONSOLE
from .http import create_session
from .msrc import _parse_msrc_csaf, _parse_msrc_sug
from .osv import _osv_extract_versions


def run_diagnostics(*, insecure: bool = False, skip_vulners: bool = False) -> None:
    _CONSOLE.rule("[bold cyan]РАСШИРЕННАЯ ДИАГНОСТИКА API[/bold cyan]")
    if insecure:
        _CONSOLE.print(
            "[yellow]TLS: проверка сертификатов отключена "
            "(--secure для проверки)[/yellow]"
        )
    env_tbl = Table.grid(padding=(0, 2))
    env_tbl.add_column(style="grey62")
    env_tbl.add_column()
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "REQUESTS_CA_BUNDLE"):
        val = os.getenv(var)
        if val and "PROXY" in var:
            val = "задано"
        style = "red" if val else "grey39"
        env_tbl.add_row(f"{var}:", f"[{style}]{val or '—'}[/{style}]")
    _CONSOLE.print(
        Panel(
            env_tbl,
            title="[bold]Окружение[/bold]",
            border_style="grey39",
            box=box.ROUNDED,
        )
    )
    try:
        ip_str = socket.gethostbyname("services.nvd.nist.gov")
        _CONSOLE.print(f"DNS services.nvd.nist.gov → {ip_str}")
    except Exception as e:
        _CONSOLE.print(f"DNS → [red]ERROR {e}[/red]")

    nvd_key = _load_secret("NVD_API_KEY")
    circl_key = _load_secret("CIRCL_API_KEY")
    gh_token = _load_secret("GITHUB_TOKEN")
    vulners_key = None if skip_vulners else _load_secret("VULNERS_API_KEY")

    _CONSOLE.print(
        f"NVD key:    [bold]{_fingerprint(nvd_key) if nvd_key else 'not set'}[/bold]"
    )
    _CONSOLE.print(
        f"GitHub tok: [bold]{_fingerprint(gh_token) if gh_token else 'not set'}[/bold]"
    )
    _CONSOLE.print(
        f"Vulners:    "
        f"[bold]{_fingerprint(vulners_key) if vulners_key else 'not set'}"
        f"[/bold]"
    )

    _CONSOLE.print(f"CIRCL key: {_fingerprint(circl_key) if circl_key else 'not set'}")
    session = create_session(insecure=insecure)
    try:
        _CONSOLE.rule("[bold]NVD endpoints[/bold]")
        for label, url in (
            ("no params", "https://services.nvd.nist.gov/rest/json/cves/2.0"),
            (
                HC_TEST_CVE,
                f"https://services.nvd.nist.gov/rest/json/cves/2.0"
                f"?cveIds={HC_TEST_CVE}",
            ),
        ):
            _CONSOLE.print(f"[bold]{label}[/bold]")
            try:
                r = session.get(
                    url,
                    headers=({"apiKey": nvd_key} if nvd_key else None),
                    timeout=(10, 30),
                )
                color = "green" if r.status_code == 200 else "red"
                preview = ""
                if r.status_code == 200:
                    try:
                        d = r.json()
                        preview = (
                            f"  totalResults={d.get('totalResults', '?')}  "
                            f"vulns={len(d.get('vulnerabilities') or [])}"
                        )
                    except Exception:
                        pass
                _CONSOLE.print(
                    f"  NVD [{color}]HTTP {r.status_code}[/{color}]"
                    f"  len={len(r.content)}b{preview}"
                )
            except Exception as e:
                _CONSOLE.print(f"  NVD [red]ERROR {type(e).__name__}: {e}[/red]")

        _CONSOLE.rule("[bold]MSRC: provider-metadata + CSAF + SUG[/bold]")
        try:
            r = session.get(MSRC_PROVIDER_META, timeout=(10, 30))
            color = "green" if r.status_code == 200 else "red"
            info = ""
            if r.status_code == 200:
                try:
                    d = r.json()
                    info = (
                        f"  distributions="
                        f"{len(d.get('distributions', []))}  "
                        f"updated={d.get('last_updated', '?')}"
                    )
                except Exception:
                    pass
            _CONSOLE.print(
                f"  provider-meta [{color}]HTTP {r.status_code}[/{color}]{info}"
            )
        except Exception as e:
            _CONSOLE.print(f"  provider-meta [red]ERROR {type(e).__name__}: {e}[/red]")

        for cve in [HC_MSRC_CVE, "CVE-2017-0144", "CVE-2020-16958", "CVE-2020-17103"]:
            _CONSOLE.print(f"[bold]{cve}[/bold]")
            year = cve.split("-")[1]
            csaf_url = (
                f"https://msrc.microsoft.com/csaf/advisories/"
                f"{year}/msrc_{cve.lower()}.json"
            )
            try:
                r = session.get(csaf_url, timeout=(10, 30))
                color = "green" if r.status_code == 200 else "red"
                info = ""
                if r.status_code == 200:
                    try:
                        parsed = _parse_msrc_csaf(r.json())
                        info = (
                            f"  title={parsed.title[:40]!r}  "
                            f"msrc_id={parsed.msrc_id}  "
                            f"kb={parsed.kb_number}"
                        )
                    except Exception as e:
                        info = f"  parse error: {e}"
                _CONSOLE.print(
                    f"  CSAF   [{color}]HTTP {r.status_code}[/{color}]{info}"
                )
            except Exception as e:
                _CONSOLE.print(f"  CSAF   [red]ERROR {type(e).__name__}: {e}[/red]")
            sug_url = MSRC_SUG_API.format(cve=cve)
            try:
                r = session.get(sug_url, timeout=(10, 30))
                color = "green" if r.status_code == 200 else "red"
                info = ""
                if r.status_code == 200:
                    try:
                        parsed = _parse_msrc_sug(r.json())
                        info = (
                            f"  title={parsed.title[:40]!r}  "
                            f"msrc_id={parsed.msrc_id}  "
                            f"kb={parsed.kb_number}"
                        )
                    except Exception as e:
                        info = f"  parse error: {e}"
                _CONSOLE.print(
                    f"  SUG    [{color}]HTTP {r.status_code}[/{color}]{info}"
                )
            except Exception as e:
                _CONSOLE.print(f"  SUG    [red]ERROR {type(e).__name__}: {e}[/red]")

        _CONSOLE.rule("[bold]OSV / CIRCL[/bold]")
        try:
            r = session.get(OSV_API_URL.format(cve=HC_TEST_CVE), timeout=(10, 30))
            color = "green" if r.status_code == 200 else "red"
            info = ""
            if r.status_code == 200:
                try:
                    pkg, intro, fixed = _osv_extract_versions(r.json())
                    info = f"  pkg={pkg} introduced={intro} fixed={fixed}"
                except Exception:
                    pass
            _CONSOLE.print(
                f"  OSV   [{color}]HTTP {r.status_code}[/{color}]"
                f"  len={len(r.content)}b{info}"
            )
        except Exception as e:
            _CONSOLE.print(f"  OSV   [red]ERROR {type(e).__name__}: {e}[/red]")
        try:
            r = session.post(
                "https://vulnerability.circl.lu/api/vulnerability/bulk",
                json={"ids": [HC_TEST_CVE]},
                headers={"X-API-KEY": circl_key} if circl_key else None,
                timeout=(10, 30),
            )
            color = "green" if r.status_code == 200 else "red"
            info = ""
            if r.status_code == 200:
                try:
                    result = _circl_extract_all(r.json()["data"][0]["vulnerability"] or {})
                    if result.has_data:
                        info += f"  CVSS={result.base_score} ({result.version})"
                    info += f"  EPSS={result.epss}"
                except Exception:
                    pass
            _CONSOLE.print(
                f"  CIRCL bulk [{color}]HTTP {r.status_code}[/{color}]"
                f"  quota/min={r.headers.get('X-RateLimit-Limit', '?')}"
                f"  len={len(r.content)}b{info}"
            )
        except Exception as e:
            _CONSOLE.print(f"  CIRCL [red]ERROR {type(e).__name__}: {e}[/red]")

        _CONSOLE.rule("[bold]CISA KEV[/bold]")
        try:
            r = session.get(CISA_KEV_URL, timeout=(10, 60))
            color = "green" if r.status_code == 200 else "red"
            cnt = "?"
            ransom = 0
            if r.status_code == 200:
                try:
                    d = r.json().get("vulnerabilities", [])
                    cnt = len(d)
                    ransom = sum(
                        1 for v in d if v.get("knownRansomwareCampaignUse") == "Known"
                    )
                except Exception:
                    pass
            _CONSOLE.print(
                f"  [{color}]HTTP {r.status_code}[/{color}]  "
                f"записей: {cnt}  ransomware: {ransom}"
            )
        except Exception as e:
            _CONSOLE.print(f"  [red]ERROR {type(e).__name__}: {e}[/red]")

        _CONSOLE.rule("[bold]Vulners[/bold]")
        if vulners_key:
            try:
                headers = {"X-Api-Key": vulners_key, "Content-Type": "application/json"}
                payload = {"query": f"cvelist:{HC_TEST_CVE}", "size": 1}
                r = session.post(
                    VULNERS_SEARCH_API, json=payload, headers=headers, timeout=(10, 30)
                )
                color = "green" if r.status_code == 200 else "red"
                info = (
                    VULNERS_402.removeprefix("HTTP 402") if r.status_code == 402 else ""
                )
                if r.status_code == 200:
                    try:
                        d = r.json()
                        cnt = len(d.get("data", {}).get("search") or [])
                        info = f"  result={d.get('result')}  записей={cnt}"
                    except Exception:
                        pass
                _CONSOLE.print(f"  [{color}]HTTP {r.status_code}[/{color}]{info}")
            except Exception as e:
                _CONSOLE.print(f"  [red]ERROR {type(e).__name__}: {e}[/red]")
        else:
            _CONSOLE.print(
                "  [grey62]Vulners отключён или ключ не задан, пропуск[/grey62]"
            )
    finally:
        session.close()
