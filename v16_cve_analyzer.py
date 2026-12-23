#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CVE Analyzer v15 — refactored + recursive .xls ingestion.

Изменения относительно базовой v15:
  * Секреты — только через env / ~/.config/cve-analyzer/.
  * TLS-проверка включена; --secure для проверки, --insecure по умолчанию.
  * SqliteCache (WAL, JSON BLOB).
  * ExcelWriter с debounced flush; Col(IntEnum) == HEADERS.
  * process_one_cve разбит на gather_* / derive_metrics / build_row.
  * Healthcheck — единый _hc_probe + адаптеры.
  * Рекурсивный сбор .xls/.xlsx/.xlsm, склейка в один DataFrame в памяти.
  * Выход всегда .xlsx (openpyxl не умеет BIFF8).
"""

from __future__ import annotations

import argparse
import atexit
import getpass
import hashlib
import ipaddress
import json
import logging
import os
import random
import re
import socket
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Protocol, Tuple

import pandas as pd
import requests
import urllib3
from openpyxl import Workbook, load_workbook
from openpyxl.styles import PatternFill
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box

# =========================================================================
# 0. Секреты
# =========================================================================
SCRIPT_DIR = Path(__file__).resolve().parent
_PROJECT_SECRETS_DIR = SCRIPT_DIR / ".config" / "cve-analyzer"
_HOME_SECRETS_DIR = Path.home() / ".config" / "cve-analyzer"

CACHE_DIR = SCRIPT_DIR / "cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

SECRETS_DIRS: Tuple[Path, ...] = (_PROJECT_SECRETS_DIR, _HOME_SECRETS_DIR)


def _read_secret_file(path: Path) -> Optional[str]:
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except OSError:
        return None
    if not raw:
        return None
    line = raw.strip().splitlines()[0].strip() if raw.strip() else ""
    if not line:
        return None
    m = re.match(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*[:=]\s*(.+)$", line)
    if m:
        line = m.group(1).strip()
    if len(line) >= 2 and line[0] == line[-1] and line[0] in ("'", '"'):
        line = line[1:-1].strip()
    return line or None


def _load_secret(env_name: str, *, required: bool = False,
                 prompt: bool = False) -> Optional[str]:
    v = os.getenv(env_name)
    if v and v.strip():
        return v.strip()
    for directory in SECRETS_DIRS:
        cfg_file = directory / env_name
        if cfg_file.is_file():
            value = _read_secret_file(cfg_file)
            if value:
                return value
    if prompt and sys.stdin.isatty():
        try:
            return getpass.getpass(f"{env_name}: ").strip() or None
        except (EOFError, KeyboardInterrupt):
            return None
    if required:
        searched = "\n".join(f"  - {d / env_name}" for d in SECRETS_DIRS)
        raise SystemExit(
            f"Не задан секрет {env_name}.\n"
            f"Проверены пути:\n{searched}\n"
            f"Положите файл с чистым значением в одну из этих папок "
            f"или задайте переменную окружения."
        )
    return None


def _fingerprint(secret: Optional[str]) -> str:
    if not secret:
        return "—"
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]


# =========================================================================
# 1. Логирование
# =========================================================================
def setup_logging(level: str = "INFO") -> None:
    fmt = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    fh = logging.FileHandler(CACHE_DIR / "cve_analyzer.log", encoding="utf-8")
    fh.setFormatter(fmt)
    fh.setLevel(getattr(logging, level))
    root = logging.getLogger()
    for h in root.handlers[:]:
        try:
            h.close()
        except Exception:
            pass
        root.removeHandler(h)
    root.setLevel(getattr(logging, level))
    root.addHandler(fh)
    atexit.register(logging.shutdown)


setup_logging("INFO")
log = logging.getLogger("MAIN")
api_log = logging.getLogger("NVD")
msrc_log = logging.getLogger("MSRC")
exp_log = logging.getLogger("EXPLOIT")
xl_log = logging.getLogger("EXCEL")
cisa_log = logging.getLogger("CISA")
fb_log = logging.getLogger("FALLBACK")
hc_log = logging.getLogger("HEALTHCHECK")


# =========================================================================
# 2. Константы
# =========================================================================
PROGRESS_DB = str(CACHE_DIR / "cve_analyzer_progress.sqlite")
NVD_CACHE_DB = str(CACHE_DIR / "nvd_cache_v15.sqlite")
OSV_CACHE_DB = str(CACHE_DIR / "osv_cache_v15.sqlite")
CIRCL_CACHE_DB = str(CACHE_DIR / "circl_cache_v15.sqlite")
CISA_CACHE_DB = str(CACHE_DIR / "cisa_kev_cache_v15.sqlite")
MSRC_CACHE_DB = str(CACHE_DIR / "msrc_cache_v15.sqlite")

MODES = {"1": "third-party", "2": "microsoft", "3": "all"}
CISA_KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
                "known_exploited_vulnerabilities.json")
OSV_API_URL = "https://api.osv.dev/v1/vulns/{cve}"
CIRCL_API_URL = "https://vulnerability.circl.lu/api/vulnerability/{cve}"
CIRCL_LEGACY_URL = "https://cve.circl.lu/api/cve/{cve}"
MSRC_PROVIDER_META = "https://msrc.microsoft.com/csaf/provider-metadata.json"
MSRC_CVRF_API = "https://api.msrc.microsoft.com/cvrf/v3.0/Updates('{cve}')"
MSRC_SUG_API = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/{cve}"
MS_CATALOG_SEARCH = "https://catalog.update.microsoft.com/Search.aspx?q={kb}"
VULNERS_SEARCH_API = "https://vulners.com/api/v3/search/lucene/"
VULNERS_SEARCH_ID_API = "https://vulners.com/api/v3/search/id/"

HC_TEST_CVE = "CVE-2021-44228"
HC_MSRC_CVE = "CVE-2024-21412"

MAX_JSON_DEPTH = 12
MAX_CIRCL_NODES = 20_000
MAX_URLS_PER_FIELD = 5
JITTER_SECONDS = 0.25
CISA_MIN_KEV_ENTRIES = 100
GITHUB_MIN_HOURLY_LIMIT = 1000

DEFAULT_PATH = str(Path.home() / "example.xlsx")


# =========================================================================
# 3. Config
# =========================================================================
@dataclass(frozen=True)
class HttpPolicy:
    timeout: Tuple[float, float] = (6.5, 15.5)
    max_attempts: int = 4
    backoff_base: float = 2.6
    backoff_max: float = 26.0
    retry_after_cap: float = 39.0


@dataclass(frozen=True)
class CachePolicy:
    ttl: int = 30 * 24 * 3600
    cisa_ttl: int = 24 * 3600


@dataclass(frozen=True)
class SourceFlags:
    osv: bool = True
    circl: bool = True
    cisa: bool = True
    msrc_legacy: bool = True
    exploit_check: bool = True
    enable_0day: bool = False
    min_cvss3: bool = False


@dataclass(frozen=True)
class Secrets:
    nvd_api_key: Optional[str] = None
    github_token: Optional[str] = None
    vulners_api_key: Optional[str] = None


@dataclass
class Config:
    input_file: str
    output_file: str = ""
    mode: str = "third-party"
    resume: bool = False
    skip_healthcheck: bool = False
    force_all: bool = False
    insecure: bool = True

    http: HttpPolicy = field(default_factory=HttpPolicy)
    cache: CachePolicy = field(default_factory=CachePolicy)
    flags: SourceFlags = field(default_factory=SourceFlags)
    secrets: Secrets = field(default_factory=Secrets)

    exploit_delay: float = 0.55
    msrc_delay: float = 0.65
    nvd_interval: float = 2.2
    nvd_interval_no_key: float = 8.5

    exploit_timeout: Tuple[float, float] = (5.2, 7.8)
    msrc_timeout: Tuple[float, float] = (6.5, 19.5)
    cisa_timeout: Tuple[float, float] = (13.0, 78.0)
    healthcheck_timeout: Tuple[float, float] = (4.0, 8.0)

    source_failure_threshold: int = 2
    flush_every_rows: int = 25
    progress_every: int = 10
    flush_interval_sec: float = 60.0

    disabled_sources: set = field(default_factory=set)


# =========================================================================
# 4. Утилиты: кеш, лимитер, HTTP, circuit breaker
# =========================================================================
class SqliteCache:
    def __init__(self, path: str, ttl: int):
        self.path = path
        self.ttl = ttl
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT, ts REAL)"
        )
        self._db.commit()

    def get(self, key: str) -> Optional[dict]:
        row = self._db.execute(
            "SELECT v, ts FROM kv WHERE k = ?", (key,)
        ).fetchone()
        if not row:
            return None
        value, ts = row
        if time.time() - ts > self.ttl:
            with self._lock:
                self._db.execute("DELETE FROM kv WHERE k = ?", (key,))
                self._db.commit()
            return None
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return None

    def set(self, key: str, value: dict) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO kv (k, v, ts) VALUES (?, ?, ?)",
                (key, json.dumps(value, ensure_ascii=False), time.time()),
            )

    def flush(self, force: bool = False) -> None:
        self._db.commit()

    def evict_expired(self) -> int:
        cutoff = time.time() - self.ttl
        with self._lock:
            cur = self._db.execute("DELETE FROM kv WHERE ts < ?", (cutoff,))
            self._db.commit()
        return cur.rowcount

    def close(self) -> None:
        try:
            self._db.commit()
            self._db.close()
        except Exception:
            pass


class RateLimiter:
    def __init__(self, min_interval: float):
        self.min_interval = max(0.0, min_interval)
        self._last = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            dt = self._last + self.min_interval - now
            if dt > 0:
                time.sleep(dt)
            self._last = time.monotonic()


_REDACT_RE = re.compile(
    r"(api[_-]?key|token|secret|password|apikey)=([^&\s]+)",
    re.IGNORECASE,
)


def _redact_url(url: str) -> str:
    return _REDACT_RE.sub(r"\1=***", url)


def create_session(*, insecure: bool = False) -> requests.Session:
    session = requests.Session()
    session.headers.update({
        "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/120.0.0.0 Safari/537.36"),
        "Accept": ("text/html,application/xhtml+xml,application/xml;"
                   "q=0.9,*/*;q=0.8"),
        "Accept-Language": "en-US,en;q=0.9",
    })
    retry = Retry(total=0, connect=0, read=0, status=0, redirect=5,
                  respect_retry_after_header=False, raise_on_status=False)
    adapter = HTTPAdapter(max_retries=retry, pool_connections=8, pool_maxsize=8)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.verify = not insecure
    return session


def http_request(
    method: str,
    session: requests.Session,
    url: str,
    *,
    timeout: Tuple[float, float],
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[dict] = None,
    retries: int = 1,
    policy: Optional[HttpPolicy] = None,
    logger: logging.Logger = api_log,
) -> Optional[requests.Response]:
    policy = policy or HttpPolicy()
    last_exc: Optional[Exception] = None
    for attempt in range(1, retries + 1):
        try:
            resp = session.request(
                method, url, headers=headers, json=json_body, timeout=timeout
            )
            status = resp.status_code
            if status in (429, 500, 502, 503, 504) and attempt < retries:
                base = min(policy.backoff_base ** attempt, policy.backoff_max)
                ra = resp.headers.get("Retry-After")
                if ra:
                    try:
                        base = min(float(ra), policy.retry_after_cap)
                    except (ValueError, TypeError):
                        pass
                sleep_t = base + random.uniform(0, 0.6)
                logger.warning("%s: %s, %d/%d, %.1fs",
                               _redact_url(url), status, attempt, retries, sleep_t)
                time.sleep(sleep_t)
                continue
            return resp
        except requests.exceptions.RequestException as e:
            last_exc = e
            if attempt < retries:
                sleep_t = (min(policy.backoff_base ** attempt,
                               policy.backoff_max)
                           + random.uniform(0, 0.6))
                logger.warning("%s: %s, %d/%d, %.1fs",
                               _redact_url(url), type(e).__name__,
                               attempt, retries, sleep_t)
                time.sleep(sleep_t)
                continue
            logger.error("%s: %s — %s", _redact_url(url), type(e).__name__, e)
            return None
    if last_exc:
        logger.error("%s: попытки исчерпаны — %s",
                     _redact_url(url), last_exc)
    return None


def http_get(session, url, *, timeout, headers=None, retries=1,
             policy=None, logger=api_log):
    return http_request("GET", session, url, timeout=timeout,
                        headers=headers, retries=retries,
                        policy=policy, logger=logger)


def http_post(session, url, *, timeout, headers=None, json_body=None,
              retries=1, policy=None, logger=api_log):
    return http_request("POST", session, url, timeout=timeout,
                        headers=headers, json_body=json_body,
                        retries=retries, policy=policy, logger=logger)


class SourceHealth:
    def __init__(self, threshold: int = 2):
        self.threshold = threshold
        self.failures: Dict[str, int] = {}
        self.disabled: set = set()
        self._lock = threading.Lock()

    def is_enabled(self, name: str) -> bool:
        return name not in self.disabled

    def success(self, name: str) -> None:
        with self._lock:
            self.failures[name] = 0

    def failure(self, name: str) -> None:
        with self._lock:
            n = self.failures.get(name, 0) + 1
            self.failures[name] = n
            if n >= self.threshold and name not in self.disabled:
                self.disabled.add(name)
                exp_log.warning("Источник '%s' отключён после %d неудач",
                                name, n)


# =========================================================================
# 5. Severity
# =========================================================================
_SEV_NUM = {"None": 0, "Info": 1, "Low": 2, "Medium": 3, "High": 4,
            "Critical": 5}
_NUM_SEV = {v: k for k, v in _SEV_NUM.items()}
_SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info", "None", "N/A"]

SEVERITY_MAP = {
    "критическое": "Critical", "критический": "Critical", "критичная": "Critical",
    "критично": "Critical", "высокий": "High", "высокая": "High",
    "высокое": "High", "средний": "Medium", "средняя": "Medium",
    "среднее": "Medium", "низкий": "Low", "низкая": "Low", "низкое": "Low",
    "информационный": "Info", "информационная": "Info",
    "информационное": "Info", "инфо": "Info", "неизвестно": "N/A",
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Info", "information": "Info",
    "informational": "Info", "none": "None", "n/a": "N/A", "na": "N/A",
    "unknown": "N/A", "": "N/A",
}


def normalize_severity(raw: Any) -> str:
    if raw is None or (isinstance(raw, float) and pd.isna(raw)):
        return "N/A"
    s = str(raw).strip()
    if not s:
        return "N/A"
    return SEVERITY_MAP.get(s.lower(), s if s in _SEV_ORDER else "N/A")


def sev_to_num(sev: str) -> int:
    if not sev or sev == "N/A":
        return 0
    return _SEV_NUM.get(str(sev), 0)


def num_to_sev(num: int) -> str:
    return _NUM_SEV.get(num, "N/A")


def highest_severity(*sevs: str) -> str:
    best = 0
    for s in sevs:
        if s and s != "N/A":
            best = max(best, sev_to_num(s))
    return num_to_sev(best) if best > 0 else "N/A"


def score_to_severity(score: Any) -> str:
    if not isinstance(score, (int, float)):
        return "N/A"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score >= 0.1:
        return "Low"
    return "None"


# =========================================================================
# 6. Excel: колонки
# =========================================================================
HEADERS = [
    "Узел", "CVE-идентификатор", "Заголовок уязвимости", "Дата публикации",
    "Обнаружено вендором", "Первый эксплойт (MSRC)", "Kaspersky — критичность",
    "NVD — CVSS score", "NVD — критичность", "MSRC — CVSS",
    "Exploitability", "Impact", "OSV — критичность", "CIRCL — критичность",
    "CVSS score", "Итоговая критичность", "EPSS", "Приоритет",
    "Требует внимания", "Действие", "Источники данных",
    "Затронутый пакет", "Уязвим с версии", "Исправлено в версии",
    "Наличие exploit/workaround", "Ссылки на эксплойты", "Ссылки на патч",
    "CISA KEV", "CISA Due Date", "CISA Required Action", "Ransomware",
    "MSRC — дата", "MSRC — KB", "MSRC — статья", "MSRC — download",
    "MSRC — продукт", "MSRC ID", "Статус MSRC", "Дата обнаружения",
    "Дата устранения", "Комментарий (ПО)",
]


class Col(IntEnum):
    HOST = 0
    CVE = 1
    TITLE = 2
    PUBLISHED = 3
    DISCOVERED_BY_VENDOR = 4
    FIRST_EXPLOIT_MSRC = 5
    KASPERSKY = 6
    NVD_SCORE = 7
    NVD_SEVERITY = 8
    MSRC_CVSS = 9
    EXPLOITABILITY = 10
    IMPACT = 11
    OSV_SEVERITY = 12
    CIRCL_SEVERITY = 13
    CVSS_SCORE = 14
    COMBINED_SEVERITY = 15
    EPSS = 16
    PRIORITY = 17
    NEEDS_ATTENTION = 18
    ACTION = 19
    DATA_SOURCES = 20
    AFFECTED_PACKAGE = 21
    VULNERABLE_FROM = 22
    FIXED_IN = 23
    EXPLOIT_PRESENCE = 24
    EXPLOIT_LINKS = 25
    PATCH_LINKS = 26
    CISA_KEV = 27
    CISA_DUE_DATE = 28
    CISA_REQUIRED_ACTION = 29
    RANSOMWARE = 30
    MSRC_DATE = 31
    MSRC_KB = 32
    MSRC_ARTICLE = 33
    MSRC_DOWNLOAD = 34
    MSRC_PRODUCT = 35
    MSRC_ID = 36
    MSRC_STATUS = 37
    DETECTION_DATE = 38
    REMEDIATION_DATE = 39
    COMMENT = 40


assert len(Col) == len(HEADERS), (
    f"HEADERS и Col разошлись: {len(HEADERS)} vs {len(Col)}"
)

COLUMN_WIDTHS = {
    "A": 22, "B": 17, "C": 45, "D": 20, "E": 20, "F": 20,
    "G": 20, "H": 12, "I": 16, "J": 12, "K": 14, "L": 10,
    "M": 16, "N": 16, "O": 12, "P": 18, "Q": 10, "R": 10,
    "S": 16, "T": 34, "U": 26, "V": 22, "W": 16, "X": 18,
    "Y": 35, "Z": 55, "AA": 55, "AB": 10, "AC": 14, "AD": 40,
    "AE": 12, "AF": 18, "AG": 14, "AH": 42, "AI": 42, "AJ": 30,
    "AK": 14, "AL": 12, "AM": 18, "AN": 24, "AO": 32,
}


class ExcelWriter:
    def __init__(self, path: str, flush_interval_sec: float = 60.0):
        self.path = path
        self.flush_interval_sec = flush_interval_sec
        self._dirty = 0
        self._last_save = time.monotonic()
        if os.path.exists(path):
            self._resume(path)
        else:
            self._create_new()

    def _resume(self, path: str) -> None:
        try:
            probe = load_workbook(path, read_only=True)
            try:
                header_count = probe.active.max_column
                next_row = probe.active.max_row + 1
            finally:
                probe.close()
            if header_count < len(HEADERS):
                raise ValueError(
                    f"Файл имеет {header_count} колонок, "
                    f"ожидается {len(HEADERS)}"
                )
            self.wb = load_workbook(path)
            self.ws = self.wb.active
            self.current_row = next_row
            xl_log.info("Продолжение '%s' со строки %d", path, next_row)
        except Exception as e:
            backup = f"{path}.{int(time.time())}.bak"
            try:
                os.replace(path, backup)
                xl_log.warning(
                    "Не открыть '%s' (%s), сохранён как %s", path, e, backup
                )
            except OSError:
                pass
            self._create_new()

    def _create_new(self) -> None:
        self.wb = Workbook()
        self.ws = self.wb.active
        self.ws.title = "CVE Report"
        for col_idx, header in enumerate(HEADERS, 1):
            self.ws.cell(row=1, column=col_idx, value=header)
        for letter, width in COLUMN_WIDTHS.items():
            self.ws.column_dimensions[letter].width = width
        self.current_row = 2

    def append(self, row_data: List[Any]) -> None:
        for col_idx, value in enumerate(row_data, 1):
            self.ws.cell(row=self.current_row, column=col_idx, value=value)
        self.current_row += 1
        self._dirty += 1
        if time.monotonic() - self._last_save >= self.flush_interval_sec:
            self.flush()

    def flush(self, force: bool = False) -> None:
        if not force and self._dirty == 0:
            return
        try:
            self.wb.save(self.path)
            self._dirty = 0
            self._last_save = time.monotonic()
        except Exception as e:
            xl_log.error("Не сохранить '%s': %s", self.path, e)

    def close(self) -> None:
        self.flush(force=True)
        try:
            self.wb.close()
        except Exception:
            pass


def apply_color_formatting(path: str) -> None:
    tmp = path + ".fmt.tmp"
    try:
        wb = load_workbook(path)
        try:
            ws = wb.active
            fills = {
                "critical": PatternFill(start_color="FF0000", end_color="FF0000",
                                        fill_type="solid"),
                "high": PatternFill(start_color="FFA500", end_color="FFA500",
                                    fill_type="solid"),
                "medium": PatternFill(start_color="FFFF00", end_color="FFFF00",
                                      fill_type="solid"),
                "low": PatternFill(start_color="00FF00", end_color="00FF00",
                                   fill_type="solid"),
                "na": PatternFill(start_color="CCCCCC", end_color="CCCCCC",
                                  fill_type="solid"),
                "kev": PatternFill(start_color="FF00FF", end_color="FF00FF",
                                   fill_type="solid"),
                "exploit": PatternFill(start_color="FF6600", end_color="FF6600",
                                       fill_type="solid"),
                "p1": PatternFill(start_color="B22222", end_color="B22222",
                                  fill_type="solid"),
                "ransom": PatternFill(start_color="8B0000", end_color="8B0000",
                                      fill_type="solid"),
            }
            for row in range(2, ws.max_row + 1):
                cell = ws.cell(row=row, column=Col.CVSS_SCORE + 1)
                v = cell.value
                if isinstance(v, (int, float)):
                    if v >= 9.0:
                        cell.fill = fills["critical"]
                    elif v >= 7.0:
                        cell.fill = fills["high"]
                    elif v >= 4.0:
                        cell.fill = fills["medium"]
                    elif v >= 0.1:
                        cell.fill = fills["low"]
                    else:
                        cell.fill = fills["na"]
                else:
                    cell.fill = fills["na"]
                kev_cell = ws.cell(row=row, column=Col.CISA_KEV + 1)
                if str(kev_cell.value).strip().lower() in ("да", "yes"):
                    kev_cell.fill = fills["kev"]
                expl_cell = ws.cell(row=row, column=Col.EXPLOIT_LINKS + 1)
                if expl_cell.value and str(expl_cell.value).strip() not in ("", "—"):
                    expl_cell.fill = fills["exploit"]
                prio_cell = ws.cell(row=row, column=Col.PRIORITY + 1)
                if str(prio_cell.value).strip() == "P1":
                    prio_cell.fill = fills["p1"]
                ransom_cell = ws.cell(row=row, column=Col.RANSOMWARE + 1)
                if str(ransom_cell.value).strip().lower() == "known":
                    ransom_cell.fill = fills["ransom"]
            wb.save(tmp)
        finally:
            wb.close()
        os.replace(tmp, path)
        xl_log.info("Форматирование применено")
    except Exception as e:
        xl_log.error("Ошибка форматирования: %s", e)
        try:
            os.remove(tmp)
        except OSError:
            pass


def write_app_hosts_sheet(path: str, app_to_hosts: Dict[str, set]) -> None:
    tmp = path + ".hosts.tmp"
    try:
        wb = load_workbook(path)
        try:
            if "ПО-Хосты" in wb.sheetnames:
                wb.remove(wb["ПО-Хосты"])
            ws = wb.create_sheet("ПО-Хосты")
            if not app_to_hosts:
                ws.cell(row=1, column=1, value="ПО")
                ws.cell(row=2, column=1, value="Нет данных")
                wb.save(tmp)
                return
            sorted_apps = sorted(app_to_hosts.keys())
            hosts_lists = {app: sorted(app_to_hosts[app]) for app in sorted_apps}
            max_hosts = max(len(h) for h in hosts_lists.values())
            for col_idx, app in enumerate(sorted_apps, start=1):
                ws.cell(row=1, column=col_idx, value=app)
            for row_idx in range(max_hosts):
                row_values = []
                for app in sorted_apps:
                    hosts = hosts_lists[app]
                    row_values.append(hosts[row_idx] if row_idx < len(hosts) else None)
                ws.append(row_values)
            for col_idx, app in enumerate(sorted_apps, start=1):
                letter = ws.cell(row=1, column=col_idx).column_letter
                max_len = len(app)
                for host in hosts_lists[app]:
                    max_len = max(max_len, len(str(host)))
                ws.column_dimensions[letter].width = min(max_len + 2, 50)
            wb.save(tmp)
        finally:
            wb.close()
        os.replace(tmp, path)
    except Exception as e:
        xl_log.error("Ошибка 'ПО-Хосты': %s", e, exc_info=True)
        try:
            os.remove(tmp)
        except OSError:
            pass


# =========================================================================
# 7. Чтение входного файла + рекурсивный сбор
# =========================================================================
def find_column_name(df: pd.DataFrame, candidates: List[str]) -> Optional[str]:
    lowered = {str(c).strip().lower(): c for c in df.columns}
    for cand in candidates:
        key = cand.strip().lower()
        if key in lowered:
            return lowered[key]
    return None


def find_details_sheet(file_path: str) -> Tuple[Optional[str], Optional[int]]:
    try:
        excel = pd.ExcelFile(file_path)
    except Exception as e:
        log.error("Не открыть '%s': %s", file_path, e)
        return None, None
    try:
        candidates_cve = ["CVE ID", "CVE_ID", "CVE-ID", "CVE",
                          "Vulnerability entry ID", "Vulnerability ID"]
        candidates_sev = ["Severity level", "Severity", "Level", "Criticality",
                          "Уровень критичности", "Критичность"]
        for idx, sheet in enumerate(excel.sheet_names):
            try:
                probe = excel.parse(sheet_name=sheet, nrows=10)
                cve_col = find_column_name(probe, candidates_cve)
                sev_col = find_column_name(probe, candidates_sev)
                if cve_col and sev_col:
                    log.info("Лист с CVE: '%s' (cve='%s', sev='%s')",
                             sheet, cve_col, sev_col)
                    return sheet, idx
            except Exception as e:
                log.debug("Пропуск '%s': %s", sheet, e)
        for idx, sheet in enumerate(excel.sheet_names):
            if "details" in sheet.lower():
                log.warning("Fallback на 'Details'-лист: '%s'", sheet)
                return sheet, idx
        if excel.sheet_names:
            log.warning("Fallback: '%s'", excel.sheet_names[0])
            return excel.sheet_names[0], 0
        return None, None
    finally:
        excel.close()


# =========================================================================
# 7b. Рекурсивный сбор входных файлов и слияние в единый DataFrame
# =========================================================================
CANONICAL_COLUMNS: Dict[str, List[str]] = {
    "CVE": ["CVE ID", "CVE_ID", "CVE-ID", "CVE",
            "Vulnerability entry ID", "Vulnerability ID"],
    "Severity": ["Severity level", "Severity", "Level", "Criticality",
                 "Уровень критичности", "Критичность"],
    "Vendor": ["Vendor name", "Vendor", "Vendor_Name",
               "Вендор", "Поставщик"],
    "Device": ["Device name", "Device", "Host", "Hostname",
               "Узел", "Устройство", "Имя устройства"],
    "Application": ["Application name", "Application", "App",
                    "ПО", "Приложение", "Наименование ПО"],
}


def collect_input_files(root: str) -> List[Path]:
    """Рекурсивно собрать все .xls/.xlsx/.xlsm под root.

    * root — файл → вернётся [файл];
    * root — папка → обход rglob по трём маскам;
    * при совпадении stem берётся .xlsx/.xlsm (новый формат приоритетнее).
    """
    p = Path(root)
    if p.is_file():
        return [p]
    if not p.is_dir():
        raise SystemExit(f"Путь не является ни файлом, ни папкой: {root}")

    files: List[Path] = []
    for pat in ("*.xls", "*.xlsx", "*.xlsm"):
        files.extend(p.rglob(pat))

    by_stem: Dict[Path, Path] = {}
    for f in files:
        key = f.with_suffix("").resolve()
        cur = by_stem.get(key)
        if cur is None or f.suffix.lower() in (".xlsx", ".xlsm"):
            by_stem[key] = f
    return sorted(by_stem.values())


def _canonicalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Привести колонки файла к каноническим именам (CVE, Severity, ...)."""
    rename: Dict[str, str] = {}
    for canon, candidates in CANONICAL_COLUMNS.items():
        found = find_column_name(df, candidates)
        if found and found != canon:
            rename[found] = canon
    return df.rename(columns=rename)


def load_merged_dataframe(files: List[Path]) -> pd.DataFrame:
    """Прочитать все файлы, найти лист с CVE-колонками, склеить в один df."""
    frames: List[pd.DataFrame] = []
    for f in files:
        sheet, _ = find_details_sheet(str(f))
        if sheet is None:
            log.warning("'%s': лист с CVE-колонками не найден, пропуск", f)
            continue
        try:
            df = pd.read_excel(str(f), sheet_name=sheet, dtype=str)
        except Exception as e:
            log.error("Не прочитать '%s'/%s: %s", f, sheet, e)
            continue
        df = _canonicalize_columns(df)
        if find_column_name(df, CANONICAL_COLUMNS["CVE"]) is None:
            log.warning("'%s': колонка CVE не найдена после нормализации, "
                        "пропуск", f)
            continue
        df["__source_file"] = str(f)
        frames.append(df)
        log.info("'%s': лист '%s', %d строк", f.name, sheet, len(df))

    if not frames:
        raise SystemExit("Ни одного файла с CVE-колонками не найдено")

    merged = pd.concat(frames, ignore_index=True, sort=False)
    log.info("Объединено: %d файл(ов), %d строк всего",
             len(frames), len(merged))
    return merged


def _is_microsoft_vendor(vendor_value: Any) -> bool:
    if vendor_value is None or (isinstance(vendor_value, float)
                                 and pd.isna(vendor_value)):
        return False
    return "microsoft" in str(vendor_value).lower()


def _clean_cve(raw: Any) -> Optional[str]:
    if raw is None or (isinstance(raw, float) and pd.isna(raw)):
        return None
    s = str(raw)
    s = s.replace("\xa0", " ").replace("\u202f", " ").replace("\u2009", " ")
    s = s.replace("\u2011", "-").replace("\u2010", "-").replace("\u2013", "-")
    s = "".join(ch for ch in s if ch.isprintable()).strip().upper()
    m = re.search(r"(CVE-\d{4}-\d{4,})", s)
    return m.group(1) if m else None


# =========================================================================
# 8. Источники — NVD
# =========================================================================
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
    for key, fallback_version in (("cvssMetricV31", "3.1"),
                                  ("cvssMetricV30", "3.0"),
                                  ("cvssMetricV2", "2.0")):
        if key in metrics and metrics[key]:
            try:
                primary_metric = metrics[key][0]
                cvss_data = primary_metric["cvssData"]
                score = cvss_data["baseScore"]
                result.base_score = float(score)
                result.version = cvss_data.get("version", fallback_version)
                result.severity = score_to_severity(score)
                result.has_data = True
                result.exploitability = (
                    primary_metric.get("exploitabilityScore")
                    or cvss_data.get("exploitabilityScore")
                )
                result.impact = (
                    primary_metric.get("impactScore")
                    or cvss_data.get("impactScore")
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


def nvd_lookup(cve_id: str, session: requests.Session, config: Config,
               cache: SqliteCache, limiter: RateLimiter) -> NvdResult:
    if "NVD" in config.disabled_sources:
        return NvdResult()
    cached = cache.get(cve_id)
    if cached:
        return NvdResult(**cached)
    limiter.wait()
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    headers = ({"apiKey": config.secrets.nvd_api_key}
               if config.secrets.nvd_api_key else None)
    resp = http_get(
        session, url, timeout=config.http.timeout, headers=headers,
        retries=config.http.max_attempts, policy=config.http, logger=api_log,
    )
    if resp is None:
        return NvdResult(error="network")
    if resp.status_code == 403:
        return NvdResult(error="403")
    if resp.status_code == 429:
        return NvdResult(error="429")
    if resp.status_code == 404:
        return NvdResult()
    if resp.status_code != 200:
        return NvdResult(error="http")
    try:
        payload = resp.json()
    except (json.JSONDecodeError, ValueError):
        return NvdResult(error="parse")
    parsed = parse_nvd_payload(payload)
    if not parsed.has_data:
        parsed.empty_200 = True
    cache.set(cve_id, parsed.__dict__)
    return parsed


# =========================================================================
# 9. Источники — MSRC
# =========================================================================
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


def verify_kb_in_catalog(kb: str, session: requests.Session,
                         config: Config) -> Optional[bool]:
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

    first_exploitation_dates = (
        primary_vuln.get("first_known_exploitation_dates") or []
    )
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
        cvss = (content.get("cvss_v3_1") or content.get("cvss_v3_0")
                or content.get("cvss_v3"))
        if cvss and "baseScore" in cvss:
            try:
                result.msrc_cvss = float(cvss["baseScore"])
                break
            except (ValueError, TypeError):
                pass

    for remediation in primary_vuln.get("remediations") or []:
        category = remediation.get("category", "")
        details = remediation.get("details", "") or ""
        url = remediation.get("url", "") or ""
        if (category in ("vendor_fix", "mitigation", "workaround")
                and result.remediation_details == "N/A" and details):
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
    release = (sug_record.get("ReleaseDate") or sug_record.get("PublishDate")
               or sug_record.get("releaseDate"))
    if release:
        try:
            result.release_date = pd.to_datetime(release).strftime(
                "%Y-%m-%d 00:00:00"
            )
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
        kb_raw = (kb_article.get("ArticleID") or kb_article.get("articleId")
                  or kb_article.get("KBArticleID")
                  or kb_article.get("kbArticleId") or "")
        kb_str = (
            f"KB{str(kb_raw).strip()}"
            if kb_raw and not str(kb_raw).upper().startswith("KB")
            else str(kb_raw).upper()
        )
        if kb_str and result.kb_number == "N/A":
            result.kb_number = kb_str
            result.download_url = MS_CATALOG_SEARCH.format(kb=kb_str)
        art_url = (kb_article.get("KBArticleUrl")
                   or kb_article.get("kbArticleUrl")
                   or kb_article.get("Url"))
        if art_url and result.article_url == "N/A":
            result.article_url = art_url
        if result.kb_number != "N/A" and result.article_url != "N/A":
            break
    for product in (sug_record.get("AffectedProducts")
                    or sug_record.get("affectedProducts") or []):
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


def msrc_lookup(cve_id: str, session: requests.Session, config: Config,
                cache: SqliteCache) -> MsrcResult:
    if "MSRC" in config.disabled_sources:
        return MsrcResult()
    cached = cache.get(cve_id)
    if cached:
        return MsrcResult(**cached)
    try:
        year = int(cve_id.split("-")[1])
    except (IndexError, ValueError):
        return MsrcResult()

    result = MsrcResult.empty()

    if year >= 2017:
        url = (f"https://msrc.microsoft.com/csaf/advisories/{year}/"
               f"msrc_{cve_id.lower()}.json")
        resp = http_get(session, url, timeout=config.msrc_timeout,
                        retries=3, policy=config.http, logger=msrc_log)
        if resp is not None and resp.status_code == 200:
            try:
                result = _parse_msrc_csaf(resp.json())
            except ValueError:
                pass

    if (config.flags.msrc_legacy
            and (year < 2017 or result.kb_number == "N/A")):
        cvrf_url = MSRC_CVRF_API.format(cve=cve_id)
        cvrf_resp = http_get(session, cvrf_url, timeout=config.msrc_timeout,
                             retries=2, policy=config.http, logger=msrc_log)
        if cvrf_resp is not None and cvrf_resp.status_code == 200:
            try:
                legacy = _parse_msrc_cvrf_legacy(cvrf_resp.json())
                result.merge_missing(legacy)
            except ValueError:
                pass

    if result.kb_number == "N/A" and result.title == "N/A":
        sug_url = MSRC_SUG_API.format(cve=cve_id)
        sug_resp = http_get(session, sug_url, timeout=config.msrc_timeout,
                            retries=2, policy=config.http, logger=msrc_log)
        if sug_resp is not None and sug_resp.status_code == 200:
            try:
                sug = _parse_msrc_sug(sug_resp.json())
                result.merge_missing(sug)
            except ValueError:
                pass

    kb = result.kb_number
    if kb and kb not in ("N/A", "См. статью"):
        verified = verify_kb_in_catalog(kb, session, config)
        result.kb_verified = verified
        if verified is False:
            result.download_url = "KB не найден в каталоге"

    cache.set(cve_id, result.__dict__)
    return result


# =========================================================================
# 10. Источники — OSV
# =========================================================================
@dataclass
class OsvResult:
    severity: str = "N/A"
    base_score: Optional[float] = None
    version: str = "N/A"
    has_data: bool = False
    published: str = "N/A"
    package: str = "N/A"
    introduced: str = "N/A"
    fixed: str = "N/A"

    @classmethod
    def empty(cls) -> "OsvResult":
        return cls()


def _parse_cvss_vector_score(vector: str) -> Optional[float]:
    try:
        from cvss import CVSS3  # type: ignore
        return float(CVSS3(vector).base_score)
    except Exception:
        pass
    parts: Dict[str, str] = {}
    for token in vector.split("/")[1:]:
        if ":" in token:
            k, v = token.split(":", 1)
            parts[k] = v
    try:
        import math
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]]
        ac = {"L": 0.77, "H": 0.44}[parts["AC"]]
        pr_map = {"N": {"U": 0.85, "C": 0.85},
                  "L": {"U": 0.62, "C": 0.68},
                  "H": {"U": 0.27, "C": 0.5}}
        ui = {"N": 0.85, "R": 0.62}[parts["UI"]]
        scope = parts.get("S", "U")
        pr = pr_map[parts["PR"]][scope]
        c = {"H": 0.56, "L": 0.22, "N": 0.0}[parts["C"]]
        i = {"H": 0.56, "L": 0.22, "N": 0.0}[parts["I"]]
        a = {"H": 0.56, "L": 0.22, "N": 0.0}[parts["A"]]
        iss = 1 - ((1 - c) * (1 - i) * (1 - a))
        if scope == "U":
            impact = 6.42 * iss
            exp = 8.22 * av * ac * pr * ui
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
            exp = 8.22 * av * ac * pr * ui
        if impact <= 0:
            return 0.0
        raw = 1.08 * (impact + exp) if scope == "C" else (impact + exp)
        return math.ceil(min(raw, 10.0) * 10) / 10
    except Exception:
        return None


def _osv_extract_versions(osv_response: dict) -> Tuple[str, str, str]:
    package_name = "N/A"
    introduced_values: List[str] = []
    fixed_values: List[str] = []
    for affected in osv_response.get("affected", []) or []:
        pkg = affected.get("package") or {}
        if pkg.get("name") and package_name == "N/A":
            package_name = pkg["name"]
        for version_range in affected.get("ranges", []) or []:
            for event in version_range.get("events", []) or []:
                if ("introduced" in event
                        and event["introduced"] not in ("0", "N/A")):
                    introduced_values.append(event["introduced"])
                if "fixed" in event:
                    fixed_values.append(event["fixed"])
    introduced = (", ".join(sorted(set(introduced_values))[:3])
                  if introduced_values else "N/A")
    fixed = (", ".join(sorted(set(fixed_values))[:3])
             if fixed_values else "N/A")
    return package_name, introduced, fixed


def osv_lookup(cve_id: str, session: requests.Session, config: Config,
               cache: SqliteCache) -> OsvResult:
    if "OSV" in config.disabled_sources:
        return OsvResult()
    cached = cache.get(cve_id)
    if cached:
        return OsvResult(**cached)
    url = OSV_API_URL.format(cve=cve_id)
    resp = http_get(session, url, timeout=config.http.timeout, retries=2,
                    policy=config.http, logger=fb_log)
    if resp is None or resp.status_code != 200:
        return OsvResult()
    try:
        osv_response = resp.json()
    except ValueError:
        return OsvResult()
    score: Optional[float] = None
    version = "3.x"
    for severity_entry in osv_response.get("severity", []) or []:
        severity_type = severity_entry.get("type", "")
        score_or_vector = severity_entry.get("score", "")
        if (severity_type == "CVSS_V3"
                and isinstance(score_or_vector, str)
                and score_or_vector.startswith("CVSS:3")):
            parsed = _parse_cvss_vector_score(score_or_vector)
            if parsed is not None:
                score = parsed
                version = ("3.1" if "CVSS:3.1" in score_or_vector
                           else "3.0" if "CVSS:3.0" in score_or_vector
                           else "3.x")
                break
        if isinstance(score_or_vector, (int, float)) and score_or_vector:
            score = float(score_or_vector)
            version = "3.x"
            break
    pkg, introduced, fixed = _osv_extract_versions(osv_response)
    result = OsvResult(
        severity=score_to_severity(score),
        base_score=score,
        version=version,
        has_data=score is not None,
        published=osv_response.get("published", "N/A"),
        package=pkg,
        introduced=introduced,
        fixed=fixed,
    )
    cache.set(cve_id, result.__dict__)
    return result


# =========================================================================
# 11. Источники — CIRCL
# =========================================================================
@dataclass
class CirclResult:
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
    collected_scores: List[Tuple[float, str, float]] = []
    epss_values: List[float] = []
    patch_urls: List[str] = []
    seen_nodes = [0]

    version_keys = {
        "cvssV4_0": ("4.0", 4.0), "cvssV3_1": ("3.1", 3.1),
        "cvssV3_0": ("3.0", 3.0), "cvssV30": ("3.0", 3.0),
        "cvssV3": ("3.x", 3.0), "cvss": ("3.x", 3.0),
        "cvssV2_0": ("2.0", 2.0), "cvssV2": ("2.0", 2.0),
    }

    def walk(node: Any, depth: int = 0) -> None:
        if depth > MAX_JSON_DEPTH or node is None:
            return
        if seen_nodes[0] > MAX_CIRCL_NODES:
            return
        seen_nodes[0] += 1
        if isinstance(node, dict):
            for metric_key, (ver, prio) in version_keys.items():
                metric_value = node.get(metric_key)
                score = None
                if isinstance(metric_value, (int, float)) and metric_value:
                    score = float(metric_value)
                elif isinstance(metric_value, str):
                    try:
                        score = float(metric_value)
                    except ValueError:
                        pass
                elif isinstance(metric_value, dict):
                    inner = (metric_value.get("baseScore")
                             or metric_value.get("score"))
                    if isinstance(inner, (int, float)) and inner:
                        score = float(inner)
                if score is not None:
                    collected_scores.append((score, ver, prio))
            if "baseScore" in node and isinstance(node["baseScore"],
                                                  (int, float)):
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
            if (url and isinstance(url, str)
                    and node.get("category") in ("vendor_fix", "mitigation",
                                                  "workaround")):
                patch_urls.append(url)
            for v in node.values():
                walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node:
                walk(item, depth + 1)

    walk(circl_response)

    result = CirclResult()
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


def _circl_fetch(url: str, session: requests.Session,
                 config: Config) -> Optional[dict]:
    resp = http_get(session, url, timeout=config.http.timeout, retries=2,
                    policy=config.http, logger=fb_log)
    if resp is None or resp.status_code != 200:
        return None
    try:
        return resp.json()
    except ValueError:
        return None


def circl_lookup(cve_id: str, session: requests.Session, config: Config,
                 cache: SqliteCache) -> CirclResult:
    if "CIRCL" in config.disabled_sources:
        return CirclResult()
    cached = cache.get(cve_id)
    if cached:
        return CirclResult(**cached)
    circl_response = _circl_fetch(CIRCL_API_URL.format(cve=cve_id),
                                   session, config)
    result = (_circl_extract_all(circl_response) if circl_response
              else CirclResult())
    if not result.has_data:
        legacy = _circl_fetch(CIRCL_LEGACY_URL.format(cve=cve_id),
                              session, config)
        if legacy:
            legacy_result = _circl_extract_all(legacy)
            if legacy_result.has_data:
                result = legacy_result
    cache.set(cve_id, result.__dict__)
    return result


# =========================================================================
# 12. CISA KEV
# =========================================================================
def load_cisa_kev(session: requests.Session, config: Config) -> Dict[str, dict]:
    if not config.flags.cisa or "CISA" in config.disabled_sources:
        return {}
    cache = SqliteCache(CISA_CACHE_DB, config.cache.cisa_ttl)
    try:
        row = cache._db.execute(
            "SELECT k, v FROM kv WHERE k = '_kev_index'"
        ).fetchone()
        if row:
            cisa_log.info("CISA KEV из кэша")
            return json.loads(row[1])
    except Exception as e:
        cisa_log.warning("CISA KEV кэш повреждён: %s", e)

    cisa_log.info("Скачивание CISA KEV...")
    resp = http_get(session, CISA_KEV_URL, timeout=config.cisa_timeout,
                    retries=3, policy=config.http, logger=cisa_log)
    if resp is None or resp.status_code != 200:
        cisa_log.error("CISA KEV недоступен")
        return {}
    try:
        payload = resp.json()
    except ValueError:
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
    with cache._lock:
        cache._db.execute(
            "INSERT OR REPLACE INTO kv (k, v, ts) VALUES (?, ?, ?)",
            ("_kev_index", json.dumps(index, ensure_ascii=False), time.time()),
        )
        cache._db.commit()
    cisa_log.info("CISA KEV загружен: %d записей", len(index))
    return index


# =========================================================================
# 13. Exploits
# =========================================================================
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
        sources.append(ExploitSource(
            "exploit-db.com",
            "https://www.exploit-db.com/search?cve={cve}",
            _pred_exploitdb,
        ))
    if "PacketStorm" not in config.disabled_sources:
        sources.append(ExploitSource(
            "packetstormsecurity.com",
            "https://packetstormsecurity.com/search/?q={cve}",
            _pred_packetstorm,
        ))
    if "GitHub" not in config.disabled_sources and gh_headers:
        sources.append(ExploitSource(
            "github.com (repos)",
            "https://api.github.com/search/repositories?q={cve}+exploit",
            _pred_github_api,
            headers=gh_headers,
        ))
        sources.append(ExploitSource(
            "nuclei-templates",
            ("https://api.github.com/search/code?q="
             "{cve}+repo:projectdiscovery/nuclei-templates"),
            _pred_github_api,
            headers=gh_headers,
        ))
        sources.append(ExploitSource(
            "metasploit",
            ("https://api.github.com/search/code?q="
             "{cve}+repo:rapid7/metasploit-framework"),
            _pred_github_api,
            headers=gh_headers,
        ))
    if ("Vulners" not in config.disabled_sources
            and config.secrets.vulners_api_key):
        sources.append(ExploitSource(
            "vulners.com",
            VULNERS_SEARCH_API,
            _pred_vulners,
            headers={
                "X-Api-Key": config.secrets.vulners_api_key,
                "Content-Type": "application/json",
            },
            method="POST",
            payload_builder=_vulners_payload,
        ))
    if config.flags.enable_0day and "0day" not in config.disabled_sources:
        sources.append(ExploitSource(
            "0day.today",
            "https://0day.today/search?search_request={cve}",
            _pred_0day,
        ))
    return sources


def _check_one_source(source: ExploitSource, cve_id: str,
                      session: requests.Session, config: Config
                      ) -> Tuple[List[str], Optional[str]]:
    url = source.url_template.format(cve=cve_id)
    try:
        if source.method == "POST":
            payload = (source.payload_builder(cve_id)
                       if source.payload_builder else {})
            resp = session.post(url, json=payload,
                                timeout=config.exploit_timeout,
                                headers=source.headers)
        else:
            resp = session.get(url, timeout=config.exploit_timeout,
                               headers=source.headers)
    except requests.exceptions.RequestException as e:
        return [], type(e).__name__
    if resp.status_code in (401, 403) and "github.com" in source.name:
        return [], "auth"
    if resp.status_code in (401, 403) and source.name == "vulners.com":
        return [], "auth"
    if resp.status_code != 200:
        if resp.status_code in (429, 500, 502, 503, 504):
            return [], f"http_{resp.status_code}"
        return [], None
    try:
        urls = source.predicate(resp, cve_id)
    except Exception:
        urls = []
    return urls, None


def check_exploits(cve_id: str, session: requests.Session, config: Config,
                   sources: List[ExploitSource], health: SourceHealth) -> dict:
    found_urls: Dict[str, List[str]] = {}
    checked: List[str] = []
    errors: List[str] = []
    active = [s for s in sources if health.is_enabled(s.name)]
    if not active:
        return {"text": "Все источники эксплойтов выключены",
                "found_sources": [], "found_urls": [],
                "checked": [], "errors": []}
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
    text = (f"Найдено в {len(found_urls)} источниках: "
            f"{', '.join(found_urls.keys())}"
            if found_urls
            else "Не найдено подтверждений о наличии публичных эксплойтов")
    return {
        "text": text,
        "found_sources": list(found_urls.keys()),
        "found_urls": all_links,
        "checked": checked,
        "errors": errors,
    }


def vulners_enrich_lookup(cve_id: str, session: requests.Session,
                          config: Config) -> dict:
    result = {
        "epss": None,
        "cisa_kev": False,
        "cvss_score": None,
        "cvss_vector": None,
        "exploit_refs": [],
    }
    if not config.secrets.vulners_api_key:
        return result
    try:
        payload = {"id": cve_id, "references": True}
        headers = {
            "X-Api-Key": config.secrets.vulners_api_key,
            "Content-Type": "application/json",
        }
        resp = session.post(VULNERS_SEARCH_ID_API, json=payload,
                            headers=headers, timeout=config.http.timeout)
        if resp.status_code != 200:
            return result
        data = resp.json()
        if data.get("result") != "OK":
            return result
        cve_data = data.get("data", {}).get(cve_id, {})
        if not cve_data:
            return result
        epss_info = cve_data.get("epss", [])
        if epss_info and isinstance(epss_info, list):
            try:
                result["epss"] = max(
                    float(item.get("epss", 0)) for item in epss_info
                )
            except (ValueError, TypeError):
                pass
        if cve_data.get("cisa_kev"):
            result["cisa_kev"] = True
        elif cve_data.get("enchantments", {}).get("cisa_kev"):
            result["cisa_kev"] = True
        cvss_list = cve_data.get("cvss", [])
        if cvss_list and isinstance(cvss_list, list):
            try:
                best_cvss = max(cvss_list, key=lambda x: x.get("score", 0))
                result["cvss_score"] = float(best_cvss.get("score"))
                result["cvss_vector"] = best_cvss.get("vector")
            except (ValueError, TypeError):
                pass
        refs = data.get("data", {}).get("references", [])
        if not refs:
            refs = cve_data.get("references", [])
        for ref in refs:
            ref_type = (ref.get("type") or "").lower()
            if ref_type in ("exploit", "poc", "metasploit", "githubexploit"):
                ref_url = ref.get("href") or ref.get("url")
                if ref_url:
                    result["exploit_refs"].append(ref_url)
    except Exception as e:
        exp_log.debug("Vulners enrich error for %s: %s", cve_id, e)
    return result


# =========================================================================
# 14. Производные поля
# =========================================================================
def _compute_priority(combined_sev: str, is_kev: bool,
                      epss: Optional[float], has_exploit: bool) -> str:
    sev_num = sev_to_num(combined_sev)
    if sev_num >= 5 and (is_kev or (epss is not None and epss > 0.5)
                         or has_exploit):
        return "P1"
    if sev_num >= 4 and is_kev and epss is not None and epss > 0.5:
        return "P1"
    if sev_num >= 4 and (has_exploit or is_kev):
        return "P2"
    if sev_num >= 5:
        return "P2"
    return "P3"


def _compute_needs_attention(combined_sev: str, is_kev: bool,
                             epss: Optional[float],
                             has_exploit: bool) -> str:
    sev_num = sev_to_num(combined_sev)
    if (sev_num >= 4 or is_kev or (epss is not None and epss > 0.5)
            or has_exploit):
        return "Да"
    return "Нет"


def _compute_action(fixed_version: str, patch_urls: List[str],
                    remediation_urls: List[str], exploit_urls: List[str],
                    msrc_remediation: Optional[str] = None) -> str:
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


def _pick_published(nvd: NvdResult, msrc: MsrcResult, circl: CirclResult,
                    osv: OsvResult) -> str:
    candidates = [nvd.published, msrc.disclosure_date, circl.published,
                  osv.published]
    for value in candidates:
        if value and value != "N/A":
            return _norm_date(value)
    return "N/A"


def _pick_cvss_score(nvd: NvdResult, circl: CirclResult, osv: OsvResult,
                     min_cvss3: bool
                     ) -> Tuple[Optional[float], str, str, Optional[float],
                                 Optional[float]]:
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
            candidates.append((float(score), ver, name,
                               source_result.severity))
    if not candidates:
        return None, "N/A", "N/A", None, None
    candidates.sort(
        key=lambda c: (version_priority(c[1]), source_pref.get(c[2], 0)),
        reverse=True,
    )
    score, ver, src, sev = candidates[0]
    source_map = {"NVD": nvd, "CIRCL": circl, "OSV": osv}
    src_obj = source_map[src]
    return (score, sev, ver,
            getattr(src_obj, "exploitability", None),
            getattr(src_obj, "impact", None))


# =========================================================================
# 15. Обработка одной CVE
# =========================================================================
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


def gather_sources(cve_id: str, meta: dict, ctx: "RunContext",
                    ) -> SourceData:
    config = ctx.config
    nvd = nvd_lookup(cve_id, ctx.session, config, ctx.nvd_cache,
                     ctx.nvd_limiter)
    osv = (osv_lookup(cve_id, ctx.session, config, ctx.osv_cache)
           if config.flags.osv else OsvResult())
    circl = (circl_lookup(cve_id, ctx.session, config, ctx.circl_cache)
             if config.flags.circl else CirclResult())

    vulners_data: dict = {"epss": None, "cisa_kev": False,
                          "cvss_score": None, "exploit_refs": []}
    if (config.secrets.vulners_api_key
            and "Vulners" not in config.disabled_sources):
        time.sleep(0.2 + random.uniform(0, JITTER_SECONDS))
        try:
            vulners_data = vulners_enrich_lookup(cve_id, ctx.session, config)
        except Exception as e:
            exp_log.debug("%s: Vulners enrich упал — %s", cve_id, e)

    msrc = MsrcResult()
    if meta.get("is_microsoft", False) and "MSRC" not in config.disabled_sources:
        time.sleep(config.msrc_delay + random.uniform(0, JITTER_SECONDS))
        try:
            msrc = msrc_lookup(cve_id, ctx.session, config, ctx.msrc_cache)
        except Exception as e:
            msrc_log.error("%s: MSRC упал — %s", cve_id, e)

    if nvd.error in ("network", "429", "http"):
        ctx.source_health.failure("NVD")
    elif nvd.error is None:
        ctx.source_health.success("NVD")

    return SourceData(nvd=nvd, osv=osv, circl=circl, msrc=msrc,
                      vulners=vulners_data)


def gather_exploits(cve_id: str, sources: SourceData,
                    ctx: "RunContext") -> Optional[ExploitData]:
    config = ctx.config
    if not config.flags.exploit_check or not ctx.exploit_sources:
        return None
    time.sleep(config.exploit_delay + random.uniform(0, JITTER_SECONDS))
    try:
        details = check_exploits(cve_id, ctx.session, config,
                                 ctx.exploit_sources, ctx.source_health)
    except Exception as e:
        exp_log.error("%s: exploit упал — %s", cve_id, e)
        return ExploitData(text="Ошибка проверки", found_sources=[],
                           found_urls=[], checked=[], errors=[])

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


def gather_kev(cve_id: str, sources: SourceData,
               ctx: "RunContext") -> Optional[dict]:
    kev = ctx.cisa_kev.get(cve_id) if ctx.cisa_kev else None
    if not kev and sources.vulners.get("cisa_kev"):
        kev = {"due_date": "N/A", "required_action": "N/A",
               "ransomware": "Unknown", "_source": "vulners"}
    return kev


def derive_metrics(sources: SourceData, exploit: Optional[ExploitData],
                   kev: Optional[dict], meta: dict,
                   config: Config) -> DerivedMetrics:
    kaspersky_sev = meta.get("kaspersky_severity", "N/A")

    cvss_sevs = [r.severity for r in (sources.nvd, sources.osv, sources.circl)
                 if r.has_data and r.severity not in (None, "N/A")]
    combined_sev = (highest_severity(*cvss_sevs) if cvss_sevs
                    else (kaspersky_sev if kaspersky_sev != "N/A" else "N/A"))

    cvss_score, cvss_severity, cvss_ver, exploitability, impact = \
        _pick_cvss_score(sources.nvd, sources.circl, sources.osv,
                         config.flags.min_cvss3)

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
    )
    is_kev = bool(kev)
    priority = _compute_priority(combined_sev, is_kev, epss, has_exploit)
    needs_attention = _compute_needs_attention(combined_sev, is_kev, epss,
                                                has_exploit)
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


def build_row(cve_id: str, meta: dict, sources: SourceData,
              exploit: Optional[ExploitData], kev: Optional[dict],
              derived: DerivedMetrics) -> List[Any]:
    devices = ", ".join(sorted(meta.get("devices", set())))
    apps = ", ".join(sorted(meta.get("applications", set())))
    kaspersky_sev_raw = meta.get("kaspersky_severity_raw",
                                  meta.get("kaspersky_severity", "N/A"))

    nvd_score_cell = (sources.nvd.base_score
                      if isinstance(sources.nvd.base_score, (int, float))
                      else "N/A")
    msrc_cvss_cell = (sources.msrc.msrc_cvss
                      if isinstance(sources.msrc.msrc_cvss, (int, float))
                      else "N/A")
    cvss_score_cell = (derived.cvss_score
                       if isinstance(derived.cvss_score, (int, float))
                       else "N/A")
    expl_cell = (derived.exploitability
                 if isinstance(derived.exploitability, (int, float))
                 else "N/A")
    impact_cell = (derived.impact
                   if isinstance(derived.impact, (int, float))
                   else "N/A")
    epss_cell = (f"{derived.epss:.3f}"
                 if isinstance(derived.epss, (int, float)) else "N/A")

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
    if (isinstance(sources.vulners.get("cvss_score"), (int, float))
            or sources.vulners.get("epss") is not None):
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
    row[Col.PUBLISHED] = _pick_published(sources.nvd, sources.msrc,
                                          sources.circl, sources.osv)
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


def process_one_cve(cve_id: str, meta: dict,
                    ctx: "RunContext") -> ProcessedCVE:
    sources = gather_sources(cve_id, meta, ctx)
    exploit = gather_exploits(cve_id, sources, ctx)
    kev = gather_kev(cve_id, sources, ctx)
    derived = derive_metrics(sources, exploit, kev, meta, ctx.config)
    row = build_row(cve_id, meta, sources, exploit, kev, derived)
    return ProcessedCVE(
        row=row,
        sources={
            "Kaspersky": meta.get("kaspersky_severity", "N/A"),
            "NVD": sources.nvd.severity,
            "OSV": sources.osv.severity,
            "CIRCL": sources.circl.severity,
            "MSRC": (score_to_severity(sources.msrc.msrc_cvss)
                     if isinstance(sources.msrc.msrc_cvss, (int, float))
                     else "N/A"),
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
    nvd_limiter: RateLimiter
    cisa_kev: Dict[str, dict]


# =========================================================================
# 17. Вспомогательное
# =========================================================================
def _collect_app_hosts(df: pd.DataFrame, app_col: Optional[str],
                       dev_col: Optional[str]) -> Dict[str, set]:
    app_to_hosts: Dict[str, set] = {}
    if not app_col or not dev_col:
        return app_to_hosts
    columns = list(df.columns)
    try:
        app_idx = columns.index(app_col)
        dev_idx = columns.index(dev_col)
    except ValueError:
        return app_to_hosts
    for row in df.itertuples(index=False, name=None):
        app_raw = row[app_idx]
        dev_raw = row[dev_idx]
        app = str(app_raw).strip() if pd.notna(app_raw) else ""
        dev = str(dev_raw).strip() if pd.notna(dev_raw) else ""
        if app and dev:
            app_to_hosts.setdefault(app, set()).add(dev)
    return app_to_hosts


def _build_cve_index(df: pd.DataFrame, cve_col: str,
                     vendor_col: Optional[str], device_col: Optional[str],
                     app_col: Optional[str], severity_col: Optional[str]
                     ) -> Dict[str, dict]:
    index: Dict[str, dict] = {}
    columns = list(df.columns)
    cve_idx = columns.index(cve_col)
    vendor_idx = columns.index(vendor_col) if vendor_col else None
    device_idx = columns.index(device_col) if device_col else None
    app_idx = columns.index(app_col) if app_col else None
    severity_idx = columns.index(severity_col) if severity_col else None

    for row in df.itertuples(index=False, name=None):
        cve_id = _clean_cve(row[cve_idx])
        if not cve_id:
            continue

        device = ""
        if device_idx is not None and pd.notna(row[device_idx]):
            device = str(row[device_idx]).strip()

        app = ""
        if app_idx is not None and pd.notna(row[app_idx]):
            app = str(row[app_idx]).strip()

        vendor = ""
        if vendor_idx is not None and pd.notna(row[vendor_idx]):
            vendor = str(row[vendor_idx]).strip()

        severity_raw = "N/A"
        if severity_idx is not None and pd.notna(row[severity_idx]):
            severity_raw = str(row[severity_idx]).strip()

        severity_norm = normalize_severity(severity_raw)
        entry = index.setdefault(cve_id, {
            "devices": set(),
            "applications": set(),
            "vendor": vendor,
            "is_microsoft": False,
            "kaspersky_severity": severity_norm,
            "kaspersky_severity_raw": severity_raw,
        })
        if device:
            entry["devices"].add(device)
        if app:
            entry["applications"].add(app)
        if _is_microsoft_vendor(vendor):
            entry["is_microsoft"] = True
        if not entry["vendor"] and vendor:
            entry["vendor"] = vendor
        # severity — берём максимум, а не first-wins
        if sev_to_num(severity_norm) > sev_to_num(entry["kaspersky_severity"]):
            entry["kaspersky_severity"] = severity_norm
            entry["kaspersky_severity_raw"] = severity_raw
    return index


def _init_source_stats() -> Dict[str, Dict[str, int]]:
    base = {sev: 0 for sev in _SEV_ORDER}
    return {src: dict(base) for src in
            ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC", "Итоговая")}


def _init_contribution_stats() -> Dict[str, Dict[str, int]]:
    return {src: {"raised": 0, "raised_vs_kaspersky": 0, "agreed": 0,
                  "lowered": 0, "no_data": 0}
            for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC")}


def _init_exploit_stats(sources: List[ExploitSource]) -> Dict[str, dict]:
    return {src.name: {"checked": 0, "found": 0, "errors": 0}
            for src in sources}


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
            exp_stats.setdefault(src_name, {"checked": 0, "found": 0,
                                             "errors": 0})["checked"] += 1
        for src_name in result.exploit_details.found_sources:
            exp_stats.setdefault(src_name, {"checked": 0, "found": 0,
                                             "errors": 0})["found"] += 1
        for src_name in result.exploit_details.errors:
            exp_stats.setdefault(src_name, {"checked": 0, "found": 0,
                                             "errors": 0})["errors"] += 1
        if result.exploit_details.found_urls:
            stats["exploits_found_total"] = stats.get(
                "exploits_found_total", 0) + 1

    v_used = result.cvss_version_used or "N/A"
    version_counts = stats.setdefault("cvss_versions", {})
    version_counts[v_used] = version_counts.get(v_used, 0) + 1


# =========================================================================
# 18. Healthcheck
# =========================================================================
@dataclass
class HealthResult:
    name: str
    ok: bool
    detail: str
    transient: bool = False
    skipped: bool = False


def _hc_probe(name: str, session: requests.Session, config: Config,
              url: str, *, method: str = "GET",
              headers: Optional[Dict[str, str]] = None,
              json_body: Optional[dict] = None,
              retries: int = 0,
              validator: Optional[Callable[[requests.Response],
                                            Optional[str]]] = None,
              skipped_if: Optional[Callable[[], bool]] = None
              ) -> HealthResult:
    if skipped_if and skipped_if():
        return HealthResult(name, False, "пропущен", skipped=True)
    last_detail = "неизвестно"
    for attempt in range(1 + retries):
        try:
            r = session.request(method, url, headers=headers,
                                json=json_body,
                                timeout=config.healthcheck_timeout)
            status = r.status_code
            if status == 429:
                if attempt < retries:
                    time.sleep(5 * (attempt + 1) + random.uniform(0, 2))
                    continue
                return HealthResult(name, False, "HTTP 429", transient=True)
            if status == 401:
                return HealthResult(name, False, "HTTP 401")
            if status == 403:
                return HealthResult(name, False, "HTTP 403", transient=False)
            if status != 200:
                return HealthResult(name, False, f"HTTP {status}",
                                    transient=(status >= 500))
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
        return HealthResult("DNS NVD", False, f"{type(e).__name__}: {e}",
                             transient=True)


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
    result = _circl_extract_all(r.json())
    if not result.has_data:
        return None
    return f"200 OK, CVSS={result.base_score} ({result.version})"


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
    return (f"200 OK, {len(dists)} endpoints, "
            f"updated={d.get('last_updated', '?')}")


def _validate_github(r: requests.Response) -> Optional[str]:
    core = r.json().get("resources", {}).get("core", {})
    limit = core.get("limit", 0)
    remain = core.get("remaining", 0)
    if limit < GITHUB_MIN_HOURLY_LIMIT:
        return None
    return f"200 OK, {remain}/{limit}"


def _hc_nvd(session, config):
    return _hc_probe(
        "NVD", session, config,
        f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={HC_TEST_CVE}",
        headers=({"apiKey": config.secrets.nvd_api_key}
                 if config.secrets.nvd_api_key else None),
        validator=_validate_nvd,
    )


def _hc_osv(session, config):
    return _hc_probe("OSV", session, config,
                     OSV_API_URL.format(cve=HC_TEST_CVE),
                     validator=_validate_osv)


def _hc_circl(session, config):
    return _hc_probe("CIRCL", session, config,
                     CIRCL_API_URL.format(cve=HC_TEST_CVE),
                     retries=2, validator=_validate_circl)


def _hc_cisa(session, config):
    return _hc_probe("CISA", session, config, CISA_KEV_URL,
                     validator=_validate_cisa)


def _hc_msrc(session, config):
    return _hc_probe("MSRC", session, config, MSRC_PROVIDER_META,
                     validator=_validate_msrc)


def _hc_github(session, config):
    return _hc_probe(
        "GitHub", session, config,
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
        "ExploitDB", session, config,
        f"https://www.exploit-db.com/search?cve={HC_TEST_CVE}",
        retries=1,
    )


def _hc_packetstorm(session, config):
    return _hc_probe(
        "PacketStorm", session, config,
        f"https://packetstormsecurity.com/search/?q={HC_TEST_CVE}",
    )


def _hc_vulners(session, config):
    def _validate(r):
        data = r.json()
        if data.get("result") != "OK":
            return None
        cnt = len(data.get("data", {}).get("search") or [])
        return f"200 OK, найдено {cnt} записей"

    return _hc_probe(
        "Vulners", session, config, VULNERS_SEARCH_API,
        method="POST",
        headers={
            "X-Api-Key": config.secrets.vulners_api_key,
            "Content-Type": "application/json",
        },
        json_body={"query": f"cvelist:{HC_TEST_CVE}", "size": 1},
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
        tasks: List[Tuple[str, Callable]] = [("DNS", _hc_dns_nvd)]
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
        if config.flags.exploit_check:
            if "GitHub" not in config.disabled_sources:
                tasks.append(("GitHub", lambda: _hc_github(session, config)))
            if "ExploitDB" not in config.disabled_sources:
                tasks.append(("ExploitDB",
                              lambda: _hc_exploitdb(session, config)))
            if "PacketStorm" not in config.disabled_sources:
                tasks.append(("PacketStorm",
                              lambda: _hc_packetstorm(session, config)))
            if "Vulners" not in config.disabled_sources:
                tasks.append(("Vulners",
                              lambda: _hc_vulners(session, config)))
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
                    res = HealthResult(name, False,
                                       f"{type(e).__name__}: {e}")
                results[res.name] = res
    finally:
        session.close()

    ordered = [results[n] for n, _ in tasks if n in results]
    table = Table(title="[bold]Доступность источников[/bold]",
                  box=box.SIMPLE_HEAVY, header_style="bold white on grey23",
                  title_style="bold cyan")
    table.add_column("Источник", style="bold", min_width=14)
    table.add_column("Статус", justify="center", min_width=10)
    table.add_column("Детали", min_width=50)
    n_ok = 0
    for r in ordered:
        if r.ok:
            table.add_row(r.name, "[bold green]OK[/bold green]", r.detail)
            n_ok += 1
        elif r.transient:
            table.add_row(r.name, "[bold yellow]WARN[/bold yellow]",
                          r.detail + "  [dim](времен., не отключаем)[/dim]")
        elif r.skipped:
            table.add_row(r.name, "[grey62]SKIP[/grey62]",
                          r.detail + "  [dim](опционально)[/dim]")
        else:
            table.add_row(r.name, "[bold red]FAIL[/bold red]", r.detail)
    _CONSOLE.print(table)

    disabled: set = set()
    if not config.force_all:
        name_to_source = {
            "DNS": "NVD", "DNS NVD": "NVD", "NVD": "NVD",
            "OSV": "OSV", "CIRCL": "CIRCL", "CISA": "CISA",
            "MSRC": "MSRC", "GitHub": "GitHub",
            "ExploitDB": "ExploitDB", "PacketStorm": "PacketStorm",
            "Vulners": "Vulners", "0day": "0day",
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
                hc_log.warning("Источник '%s' временно недоступен (%s) — не "
                               "отключаем", src, r.detail)
            else:
                disabled.add(src)
                hc_log.warning("Источник '%s' недоступен (%s) — отключаем",
                               src, r.detail)
    config.disabled_sources = disabled
    if disabled:
        _CONSOLE.print(f"[yellow]Отключены:[/yellow] "
                        f"[bold]{', '.join(sorted(disabled))}[/bold]")
    else:
        _CONSOLE.print(f"[green]Все источники доступны ({n_ok}/{len(ordered)})"
                        f"[/green]")
    return results


# =========================================================================
# 19. Dashboard
# =========================================================================
_CONSOLE = Console()
_DASH_STATE: Dict[str, Any] = {"start": None}


def _sev_style(sev: str) -> str:
    return {
        "Critical": "bold red", "High": "bold dark_orange",
        "Medium": "bold yellow", "Low": "bold green", "Info": "bold cyan",
        "None": "grey62", "N/A": "grey39",
    }.get(sev, "white")


def render_dashboard(stats: dict, processed: int, total: int, mode: str,
                     elapsed: float, current_cve: str = "",
                     disabled_sources: Optional[set] = None) -> Group:
    rate = elapsed / processed if processed else 0
    remain = (total - processed) * rate

    def fmt_time(sec: float) -> str:
        sec = int(sec)
        if sec < 60:
            return f"{sec} с"
        if sec < 3600:
            return f"{sec // 60} мин {sec % 60:02d} с"
        return f"{sec // 3600} ч {(sec % 3600) // 60:02d} мин"

    pct = processed / total if total else 0
    bar_w = 40
    filled = int(bar_w * pct)
    bar = ("[cyan]" + "█" * filled + "[/cyan]"
           "[grey30]" + "░" * (bar_w - filled) + "[/grey30]")
    head_text = (f"{bar}  [bold]{processed}/{total}[/bold]  "
                 f"[bold cyan]{pct*100:5.1f}%[/bold cyan]   "
                 f"[grey62]прошло: {fmt_time(elapsed)}  ·  "
                 f"осталось: ~{fmt_time(remain)}  ·  "
                 f"{rate:.2f} с/CVE[/grey62]")
    if current_cve:
        head_text += (f"\n[grey62]последняя:[/grey62] "
                      f"[bold]{current_cve}[/bold]")
    progress_panel = Panel(
        Text.from_markup(head_text),
        title=f"[bold white on blue] {mode} [/bold white on blue]",
        border_style="blue", box=box.ROUNDED,
    )
    by_src = stats.get("by_source", _init_source_stats())
    table = Table(title="[bold]Критичность по источникам[/bold]",
                  box=box.SIMPLE_HEAVY, header_style="bold white on grey23",
                  title_style="bold cyan", pad_edge=False)
    table.add_column("Источник", style="bold", min_width=12)
    for sev in _SEV_ORDER:
        table.add_column(sev, justify="right", style=_sev_style(sev),
                         min_width=7)
    table.add_column("Всего", justify="right", style="bold", min_width=8)
    for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC", "Итоговая"):
        is_disabled = src in (disabled_sources or set())
        counts = by_src.get(src, {sev: 0 for sev in _SEV_ORDER})
        total_found = sum(counts.get(sev, 0) for sev in _SEV_ORDER
                          if sev != "N/A")
        row_values = [src] + [str(counts.get(sev, 0))
                               for sev in _SEV_ORDER] + [str(total_found)]
        style = "dim" if is_disabled else (
            "bold" if src == "Итоговая" else None)
        if is_disabled:
            row_values[0] = f"{src} (выкл)"
        table.add_row(*row_values, style=style)

    contrib_tbl = Table(title="[bold]Вклад в итоговую оценку[/bold]",
                        box=box.SIMPLE_HEAVY,
                        header_style="bold white on grey23",
                        title_style="bold cyan", pad_edge=False)
    contrib_tbl.add_column("Источник", style="bold", min_width=12)
    contrib_tbl.add_column("Поднял выше K", justify="right",
                            style="bold magenta", min_width=14)
    contrib_tbl.add_column("Согласен", justify="right", style="green",
                            min_width=10)
    contrib_tbl.add_column("Ниже итога", justify="right", style="grey62",
                            min_width=12)
    contrib_tbl.add_column("Нет данных", justify="right", style="grey39",
                            min_width=12)
    contrib = stats.get("contribution", _init_contribution_stats())
    for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC"):
        is_disabled = src in (disabled_sources or set())
        c = contrib.get(src, {})
        raised = ("—" if src == "Kaspersky"
                  else str(c.get("raised_vs_kaspersky", 0)))
        style = "dim" if is_disabled else None
        row_src = f"{src} (выкл)" if is_disabled else src
        contrib_tbl.add_row(row_src, raised, str(c.get("agreed", 0)),
                            str(c.get("lowered", 0)),
                            str(c.get("no_data", 0)), style=style)

    exp_tbl = Table(title="[bold]Поиск эксплойтов[/bold]",
                    box=box.SIMPLE_HEAVY,
                    header_style="bold white on grey23",
                    title_style="bold cyan", pad_edge=False)
    exp_tbl.add_column("Источник", style="bold", min_width=22)
    exp_tbl.add_column("Проверено", justify="right", min_width=10)
    exp_tbl.add_column("Найдено", justify="right", style="bold red",
                        min_width=10)
    exp_tbl.add_column("Ошибок", justify="right", style="yellow",
                        min_width=10)
    exp_tbl.add_column("Статус", justify="left", min_width=10)
    for src_name, c in stats.get("exploit_sources", {}).items():
        st = ("[red]выключен[/red]" if src_name in (disabled_sources or set())
              else "[green]активен[/green]")
        exp_tbl.add_row(src_name, str(c.get("checked", 0)),
                        str(c.get("found", 0)), str(c.get("errors", 0)), st)
    if not stats.get("exploit_sources"):
        exp_tbl.add_row("[dim]все выключены[/dim]", "—", "—", "—",
                        "[red]off[/red]")
    found_total = stats.get("exploits_found_total", 0)
    exp_summary = Text.from_markup(
        f"[grey62]CVE с найденным эксплойтом:[/grey62] "
        f"[bold red]{found_total}[/bold red] / {processed}")

    p1 = stats.get("priority_P1", 0)
    p2 = stats.get("priority_P2", 0)
    p3 = stats.get("priority_P3", 0)
    prio_line = Text.from_markup(
        f"[grey62]Приоритеты:[/grey62]  "
        f"[bold red]P1: {p1}[/bold red]  ·  "
        f"[bold dark_orange]P2: {p2}[/bold dark_orange]  ·  "
        f"[grey62]P3: {p3}[/grey62]")

    cvss_vstats = stats.get("cvss_versions", {})
    v_3x = sum(v for k, v in cvss_vstats.items()
               if k.startswith("3") or k.startswith("4"))
    v_2x = sum(v for k, v in cvss_vstats.items() if k.startswith("2"))
    v_na = cvss_vstats.get("N/A", 0)
    cvss_line = Text.from_markup(
        f"[grey62]CVSS версия:[/grey62]  [green]3.x/4.0: {v_3x}[/green]  ·  "
        f"[yellow]2.0: {v_2x}[/yellow]  ·  "
        f"[grey39]нет CVSS: {v_na}[/grey39]")

    extra_parts: List[str] = []
    if stats.get("cisa_kev", 0):
        extra_parts.append(f"[magenta]CISA KEV: {stats['cisa_kev']}[/magenta]")
    if stats.get("info", 0):
        extra_parts.append(f"[cyan]Info: {stats['info']}[/cyan]")
    if stats.get("errors", 0):
        extra_parts.append(f"[red]ошибок: {stats['errors']}[/red]")
    if stats.get("nvd_empty_200", 0):
        extra_parts.append(
            f"[yellow]NVD пустых 200: {stats['nvd_empty_200']}[/yellow]"
        )
    if disabled_sources:
        extra_parts.append(
            f"[dim]выключены: {', '.join(sorted(disabled_sources))}[/dim]"
        )
    parts: List[Any] = [progress_panel, table, contrib_tbl, exp_tbl,
                        exp_summary, prio_line, cvss_line]
    if extra_parts:
        parts.append(Panel(Text.from_markup("   ".join(extra_parts)),
                           border_style="grey39", box=box.ROUNDED))
    return Group(*parts)


# =========================================================================
# 20. Pipeline
# =========================================================================
class PipelineRunner:
    def __init__(self, config: Config, ctx: RunContext, writer: ExcelWriter,
                 output_file: str, cve_index: Dict[str, dict],
                 cve_list: List[str], app_to_hosts: Dict[str, set]):
        self.config = config
        self.ctx = ctx
        self.writer = writer
        self.output_file = output_file
        self.cve_index = cve_index
        self.cve_list = cve_list
        self.app_to_hosts = app_to_hosts
        self.stats = {
            "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
            "errors": 0, "not_found": 0, "rate_limited": 0, "cisa_kev": 0,
            "nvd_empty_200": 0, "priority_P1": 0, "priority_P2": 0,
            "priority_P3": 0,
            "by_source": _init_source_stats(),
            "contribution": _init_contribution_stats(),
            "cvss_versions": {},
        }
        self.processed: set = set()
        self.top_cves: List[Tuple[str, float, str]] = []
        self._disabled_sources: set = set()
        self._interrupted = False

    def _save_progress(self, current: int, total: int) -> None:
        self.ctx.progress_db.set("progress", {
            "mode": self.config.mode,
            "input_file": self.config.input_file,
            "output_file": self.output_file,
            "processed_cves": list(self.processed),
            "stats": self.stats,
            "top_cves": [list(t) for t in self.top_cves],
            "current_index": current,
            "total_cves": total,
            "clean_shutdown": False,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        self.ctx.progress_db.flush()

    def _load_progress(self) -> None:
        p = self.ctx.progress_db.get("progress")
        if not p:
            return
        if (p.get("input_file") == self.config.input_file
                and p.get("output_file") == self.output_file
                and p.get("mode") == self.config.mode):
            self.processed = set(p.get("processed_cves", []))
            if not p.get("clean_shutdown", False):
                log.warning("Предыдущий прогон был прерван; stats сбрасываю "
                            "во избежание двойного учёта.")
            else:
                loaded = p.get("stats", {})
                for k, v in loaded.items():
                    if k != "by_source":
                        self.stats[k] = v
                if "by_source" in loaded:
                    self.stats["by_source"] = loaded["by_source"]
                self.top_cves = [tuple(x) for x in p.get("top_cves", [])]
            log.info("Resume: %d уже обработано", len(self.processed))

    def _checkpoint(self) -> None:
        self._save_progress(len(self.processed), len(self.cve_list))

    def _close_resources(self) -> None:
        self.writer.close()
        for cache in (self.ctx.nvd_cache, self.ctx.osv_cache,
                      self.ctx.circl_cache, self.ctx.msrc_cache):
            cache.flush()
            cache.evict_expired()
        self.ctx.session.close()
        self.ctx.progress_db.flush()

    def run(self) -> Tuple[dict, List[Tuple[str, float, str]]]:
        if self.config.resume:
            self._load_progress()
        todo = [c for c in self.cve_list if c not in self.processed]
        total = len(todo)
        _DASH_STATE["start"] = time.time()
        self._disabled_sources.update(self.config.disabled_sources)
        current_cve = ""
        try:
            with Live(
                render_dashboard(self.stats, 0, total, self.config.mode, 0.0,
                                 "", self.config.disabled_sources),
                console=_CONSOLE, refresh_per_second=2, transient=False,
            ) as live:
                for i, cve_id in enumerate(todo, 1):
                    current_cve = cve_id
                    try:
                        result = process_one_cve(cve_id,
                                                  self.cve_index[cve_id],
                                                  self.ctx)
                    except Exception as e:
                        log.error("%s: упало — %s", cve_id, e, exc_info=True)
                        self.stats["errors"] += 1
                        self.processed.add(cve_id)
                        continue
                    self.writer.append(result.row)
                    self.processed.add(cve_id)
                    _update_stats(self.stats, result)
                    merged = (set(self.config.disabled_sources)
                              | self.ctx.source_health.disabled)
                    self._disabled_sources.clear()
                    self._disabled_sources.update(merged)
                    cvss_score: Optional[float] = None
                    cvss_raw = result.row[Col.CVSS_SCORE]
                    if isinstance(cvss_raw, (int, float)):
                        cvss_score = float(cvss_raw)
                    if cvss_score is not None:
                        self.top_cves.append(
                            (cve_id, cvss_score, result.combined_severity)
                        )
                        self.top_cves.sort(key=lambda x: x[1], reverse=True)
                        del self.top_cves[5:]
                    if i % self.config.progress_every == 0:
                        self._checkpoint()
                        self.ctx.nvd_cache.flush()
                        self.ctx.osv_cache.flush()
                        self.ctx.circl_cache.flush()
                        self.ctx.msrc_cache.flush()
                    elapsed = time.time() - _DASH_STATE["start"]
                    live.update(render_dashboard(
                        self.stats, i, total, self.config.mode,
                        elapsed, current_cve, merged,
                    ))
        except KeyboardInterrupt:
            self._interrupted = True
            log.warning("Прервано пользователем")
            _CONSOLE.print("\n[yellow]Прервано, сохраняем...[/yellow]")
        finally:
            self._close_resources()
            self._save_progress(len(self.processed), len(self.cve_list))

        if not self._interrupted:
            self.ctx.progress_db.set("progress", {
                "mode": self.config.mode,
                "input_file": self.config.input_file,
                "output_file": self.output_file,
                "processed_cves": list(self.processed),
                "stats": self.stats,
                "top_cves": [list(t) for t in self.top_cves],
                "current_index": len(self.processed),
                "total_cves": len(self.cve_list),
                "clean_shutdown": True,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })
            self.ctx.progress_db.flush()

        if not self._interrupted:
            apply_color_formatting(self.output_file)
            write_app_hosts_sheet(self.output_file, self.app_to_hosts)
        _CONSOLE.print(f"\n[bold green]Результат:[/bold green] "
                        f"{self.output_file}")
        return self.stats, self.top_cves


def run_pipeline(config: Config) -> Tuple[dict, List[Tuple[str, float, str]]]:
    log.info("Старт: input=%s, mode=%s, disabled=%s",
             config.input_file, config.mode, sorted(config.disabled_sources))

    # Рекурсивный сбор .xls/.xlsx/.xlsm и склейка в памяти
    files = collect_input_files(config.input_file)
    if not files:
        _CONSOLE.print(f"[red]Под '{config.input_file}' не найдено ни одного "
                        f".xls/.xlsx[/red]")
        return {}, []
    log.info("Найдено входных файлов: %d", len(files))
    for f in files:
        log.info("  • %s", f)

    try:
        df = load_merged_dataframe(files)
    except SystemExit as e:
        _CONSOLE.print(f"[red]{e}[/red]")
        return {}, []

    cve_col = find_column_name(df, ["CVE", "CVE ID", "CVE_ID", "CVE-ID",
                                     "Vulnerability entry ID",
                                     "Vulnerability ID"])
    vendor_col = find_column_name(df, ["Vendor", "Vendor name",
                                        "Производитель", "Поставщик",
                                        "Название поставщика"])
    device_col = find_column_name(df, ["Device", "Device name",
                                        "Устройство", "Host", "Хост",
                                        "Узел"])
    app_col = find_column_name(df, ["Application name", "Application",
                                     "Приложение", "Название приложения",
                                     "ПО"])
    sev_col = find_column_name(df, ["Severity", "Severity level",
                                     "Уровень критичности", "Критичность"])
    if cve_col is None:
        _CONSOLE.print("[red]Нет колонки CVE[/red]")
        _CONSOLE.print(f"[grey62]Колонки в объединённом файле "
                        f"({len(df.columns)}):[/grey62]")
        for c in df.columns:
            _CONSOLE.print(f"  [grey62]· '{c}'[/grey62]")
        log.error("Нет колонки CVE. Колонки=%s", list(df.columns))
        return {}, []

    if vendor_col:
        before = len(df)
        vendor_lower = df[vendor_col].astype(str).str.lower()
        is_ms_mask = vendor_lower.str.contains("microsoft", na=False)
        if config.mode == "third-party":
            df = df[~is_ms_mask]
        elif config.mode == "microsoft":
            df = df[is_ms_mask]
        log.info("Фильтр '%s': %d → %d", config.mode, before, len(df))

    app_to_hosts = _collect_app_hosts(df, app_col, device_col)
    cve_index = _build_cve_index(df, cve_col, vendor_col, device_col,
                                  app_col, sev_col)
    cve_list = sorted(cve_index.keys())
    ms_count = sum(1 for v in cve_index.values() if v.get("is_microsoft"))
    log.info("Уникальных CVE: %d, из них Microsoft: %d",
             len(cve_list), ms_count)

    # Выход — строго config.output_file (проверено в main()).
    output_file = config.output_file
    out_dir = os.path.dirname(os.path.abspath(output_file))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    session = create_session(insecure=config.insecure)
    nvd_cache = SqliteCache(NVD_CACHE_DB, config.cache.ttl)
    osv_cache = SqliteCache(OSV_CACHE_DB, config.cache.ttl)
    circl_cache = SqliteCache(CIRCL_CACHE_DB, config.cache.ttl)
    msrc_cache = SqliteCache(MSRC_CACHE_DB, config.cache.ttl)
    progress_db = SqliteCache(PROGRESS_DB, ttl=365 * 24 * 3600)
    try:
        cisa_kev = load_cisa_kev(session, config)
        exploit_sources = build_exploit_sources(config)
        health = SourceHealth(config.source_failure_threshold)
        interval = (config.nvd_interval if config.secrets.nvd_api_key
                    else config.nvd_interval_no_key)
        nvd_limiter = RateLimiter(interval)
        writer = ExcelWriter(output_file,
                             flush_interval_sec=config.flush_interval_sec)
        stats_init = {
            "exploit_sources": _init_exploit_stats(exploit_sources),
            "exploits_found_total": 0,
        }
        ctx = RunContext(
            config=config, session=session,
            nvd_cache=nvd_cache, osv_cache=osv_cache,
            circl_cache=circl_cache, msrc_cache=msrc_cache,
            progress_db=progress_db, exploit_sources=exploit_sources,
            source_health=health, nvd_limiter=nvd_limiter,
            cisa_kev=cisa_kev,
        )
        runner = PipelineRunner(config, ctx, writer, output_file,
                                 cve_index, cve_list, app_to_hosts)
        runner.stats.update(stats_init)
        return runner.run()
    finally:
        for cache in (nvd_cache, osv_cache, circl_cache, msrc_cache):
            cache.close()
        progress_db.close()


# =========================================================================
# 21. Финальный отчёт
# =========================================================================
def print_final_report(stats: dict, top: List[Tuple[str, float, str]],
                       config: Config) -> None:
    _CONSOLE.print()
    if config.disabled_sources:
        _CONSOLE.print(Panel(
            Text.from_markup(
                f"[yellow]Отключены в этом прогоне:[/yellow] "
                f"[bold]{', '.join(sorted(config.disabled_sources))}[/bold]"
            ),
            border_style="yellow", box=box.ROUNDED,
        ))
    table = Table(title="[bold cyan]Итоговая статистика по источникам"
                        "[/bold cyan]",
                  box=box.ROUNDED, header_style="bold white on grey23")
    table.add_column("Источник", style="bold")
    for sev in _SEV_ORDER:
        table.add_column(sev, justify="right", style=_sev_style(sev))
    table.add_column("Всего", justify="right", style="bold")
    by_src = stats.get("by_source", _init_source_stats())
    for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC", "Итоговая"):
        c = by_src.get(src, {})
        total_found = sum(c.get(s, 0) for s in _SEV_ORDER if s != "N/A")
        is_off = src in config.disabled_sources
        style = "dim" if is_off else ("bold" if src == "Итоговая" else None)
        row_src = f"{src} (выкл)" if is_off else src
        table.add_row(row_src, *[str(c.get(s, 0)) for s in _SEV_ORDER],
                      str(total_found), style=style)
    _CONSOLE.print(table)

    contrib = stats.get("contribution", _init_contribution_stats())
    ct = Table(title="[bold]Вклад в итоговую оценку[/bold]",
               box=box.SIMPLE_HEAVY, header_style="bold white on grey23")
    ct.add_column("Источник", style="bold")
    ct.add_column("Поднял выше K", justify="right", style="bold magenta")
    ct.add_column("Согласен", justify="right", style="green")
    ct.add_column("Ниже итога", justify="right", style="grey62")
    ct.add_column("Нет данных", justify="right", style="grey39")
    for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC"):
        c = contrib.get(src, {})
        raised = ("—" if src == "Kaspersky"
                  else str(c.get("raised_vs_kaspersky", 0)))
        is_off = src in config.disabled_sources
        style = "dim" if is_off else None
        row_src = f"{src} (выкл)" if is_off else src
        ct.add_row(row_src, raised, str(c.get("agreed", 0)),
                   str(c.get("lowered", 0)), str(c.get("no_data", 0)),
                   style=style)
    _CONSOLE.print(ct)

    meta = Table.grid(padding=(0, 3))
    meta.add_column(style="grey62")
    meta.add_column(style="bold")
    meta.add_row("Ошибки:", str(stats.get("errors", 0)))
    meta.add_row("Rate-limit:", str(stats.get("rate_limited", 0)))
    meta.add_row("NVD пустых 200:", str(stats.get("nvd_empty_200", 0)))
    meta.add_row("CISA KEV:", f"[magenta]{stats.get('cisa_kev', 0)}[/magenta]")
    meta.add_row("Эксплойты найдены:",
                 str(stats.get("exploits_found_total", 0)))
    if stats.get("info", 0):
        meta.add_row("Info:", f"[cyan]{stats['info']}[/cyan]")
    meta.add_row("P1 (критич.):",
                 f"[bold red]{stats.get('priority_P1', 0)}[/bold red]")
    meta.add_row("P2 (важные):",
                 f"[dark_orange]{stats.get('priority_P2', 0)}[/dark_orange]")
    meta.add_row("P3 (прочие):",
                 f"[grey62]{stats.get('priority_P3', 0)}[/grey62]")
    cvss_vstats = stats.get("cvss_versions", {})
    if cvss_vstats:
        v_3x = sum(v for k, v in cvss_vstats.items()
                   if k.startswith("3") or k.startswith("4"))
        v_2x = sum(v for k, v in cvss_vstats.items() if k.startswith("2"))
        v_na = cvss_vstats.get("N/A", 0)
        meta.add_row("CVSS 3.x/4.0:", f"[green]{v_3x}[/green]")
        meta.add_row("CVSS 2.0:", f"[yellow]{v_2x}[/yellow]")
        meta.add_row("Без CVSS:", f"[grey39]{v_na}[/grey39]")
    _CONSOLE.print(Panel(meta, title="[bold]Метрики[/bold]",
                          border_style="grey39", box=box.ROUNDED))

    if top:
        tt = Table(title="[bold]ТОП-5 по CVSS score[/bold]",
                   box=box.SIMPLE_HEAVY, header_style="bold white on grey23")
        tt.add_column("#", style="grey62")
        tt.add_column("CVE", style="bold cyan")
        tt.add_column("Score", justify="right")
        tt.add_column("Критичность")
        for i, (cve, score, sev) in enumerate(top, 1):
            tt.add_row(str(i), cve, f"{score}",
                       f"[{_sev_style(sev)}]{sev}[/]")
        _CONSOLE.print(tt)


# =========================================================================
# 22. Диагностика
# =========================================================================
def run_diagnostics(*, insecure: bool = True) -> None:
    _CONSOLE.rule("[bold cyan]РАСШИРЕННАЯ ДИАГНОСТИКА API[/bold cyan]")
    if insecure:
        _CONSOLE.print(
            "[yellow]TLS: проверка сертификатов отключена "
            "(--secure для проверки)[/yellow]"
        )
    env_tbl = Table.grid(padding=(0, 2))
    env_tbl.add_column(style="grey62")
    env_tbl.add_column()
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
                "REQUESTS_CA_BUNDLE"):
        val = os.getenv(var)
        style = "red" if val else "grey39"
        env_tbl.add_row(f"{var}:", f"[{style}]{val or '—'}[/{style}]")
    _CONSOLE.print(Panel(env_tbl, title="[bold]Окружение[/bold]",
                          border_style="grey39", box=box.ROUNDED))
    try:
        ip_str = socket.gethostbyname("services.nvd.nist.gov")
        _CONSOLE.print(f"DNS services.nvd.nist.gov → {ip_str}")
    except Exception as e:
        _CONSOLE.print(f"DNS → [red]ERROR {e}[/red]")

    nvd_key = _load_secret("NVD_API_KEY")
    gh_token = _load_secret("GITHUB_TOKEN")
    vulners_key = _load_secret("VULNERS_API_KEY")

    _CONSOLE.print(
        f"NVD key:    "
        f"[bold]{_fingerprint(nvd_key) if nvd_key else 'not set'}[/bold]"
    )
    _CONSOLE.print(
        f"GitHub tok: "
        f"[bold]{_fingerprint(gh_token) if gh_token else 'not set'}[/bold]"
    )
    _CONSOLE.print(
        f"Vulners:    "
        f"[bold]{_fingerprint(vulners_key) if vulners_key else 'not set'}"
        f"[/bold]"
    )

    session = create_session(insecure=insecure)
    try:
        _CONSOLE.rule("[bold]NVD endpoints[/bold]")
        for label, url in (
            ("no params",
             "https://services.nvd.nist.gov/rest/json/cves/2.0"),
            (HC_TEST_CVE,
             f"https://services.nvd.nist.gov/rest/json/cves/2.0"
             f"?cveId={HC_TEST_CVE}"),
        ):
            _CONSOLE.print(f"[bold]{label}[/bold]")
            try:
                r = session.get(url,
                                headers=({"apiKey": nvd_key}
                                         if nvd_key else None),
                                timeout=(10, 30))
                color = "green" if r.status_code == 200 else "red"
                preview = ""
                if r.status_code == 200:
                    try:
                        d = r.json()
                        preview = (f"  totalResults={d.get('totalResults', '?')}  "
                                   f"vulns={len(d.get('vulnerabilities') or [])}")
                    except Exception:
                        pass
                _CONSOLE.print(f"  NVD [{color}]HTTP {r.status_code}[/{color}]"
                               f"  len={len(r.content)}b{preview}")
            except Exception as e:
                _CONSOLE.print(f"  NVD [red]ERROR "
                                f"{type(e).__name__}: {e}[/red]")

        _CONSOLE.rule("[bold]MSRC: provider-metadata + CSAF + SUG[/bold]")
        try:
            r = session.get(MSRC_PROVIDER_META, timeout=(10, 30))
            color = "green" if r.status_code == 200 else "red"
            info = ""
            if r.status_code == 200:
                try:
                    d = r.json()
                    info = (f"  distributions="
                            f"{len(d.get('distributions', []))}  "
                            f"updated={d.get('last_updated', '?')}")
                except Exception:
                    pass
            _CONSOLE.print(f"  provider-meta "
                            f"[{color}]HTTP {r.status_code}[/{color}]{info}")
        except Exception as e:
            _CONSOLE.print(f"  provider-meta [red]ERROR "
                            f"{type(e).__name__}: {e}[/red]")

        for cve in [HC_MSRC_CVE, "CVE-2017-0144", "CVE-2020-16958",
                     "CVE-2020-17103"]:
            _CONSOLE.print(f"[bold]{cve}[/bold]")
            year = cve.split("-")[1]
            csaf_url = (f"https://msrc.microsoft.com/csaf/advisories/"
                        f"{year}/msrc_{cve.lower()}.json")
            try:
                r = session.get(csaf_url, timeout=(10, 30))
                color = "green" if r.status_code == 200 else "red"
                info = ""
                if r.status_code == 200:
                    try:
                        parsed = _parse_msrc_csaf(r.json())
                        info = (f"  title={parsed.title[:40]!r}  "
                                f"msrc_id={parsed.msrc_id}  "
                                f"kb={parsed.kb_number}")
                    except Exception as e:
                        info = f"  parse error: {e}"
                _CONSOLE.print(f"  CSAF   "
                                f"[{color}]HTTP {r.status_code}[/{color}]{info}")
            except Exception as e:
                _CONSOLE.print(f"  CSAF   [red]ERROR "
                                f"{type(e).__name__}: {e}[/red]")
            sug_url = MSRC_SUG_API.format(cve=cve)
            try:
                r = session.get(sug_url, timeout=(10, 30))
                color = "green" if r.status_code == 200 else "red"
                info = ""
                if r.status_code == 200:
                    try:
                        parsed = _parse_msrc_sug(r.json())
                        info = (f"  title={parsed.title[:40]!r}  "
                                f"msrc_id={parsed.msrc_id}  "
                                f"kb={parsed.kb_number}")
                    except Exception as e:
                        info = f"  parse error: {e}"
                _CONSOLE.print(f"  SUG    "
                                f"[{color}]HTTP {r.status_code}[/{color}]{info}")
            except Exception as e:
                _CONSOLE.print(f"  SUG    [red]ERROR "
                                f"{type(e).__name__}: {e}[/red]")

        _CONSOLE.rule("[bold]OSV / CIRCL[/bold]")
        try:
            r = session.get(OSV_API_URL.format(cve=HC_TEST_CVE),
                            timeout=(10, 30))
            color = "green" if r.status_code == 200 else "red"
            info = ""
            if r.status_code == 200:
                try:
                    pkg, intro, fixed = _osv_extract_versions(r.json())
                    info = f"  pkg={pkg} introduced={intro} fixed={fixed}"
                except Exception:
                    pass
            _CONSOLE.print(f"  OSV   [{color}]HTTP {r.status_code}[/{color}]"
                            f"  len={len(r.content)}b{info}")
        except Exception as e:
            _CONSOLE.print(f"  OSV   [red]ERROR "
                            f"{type(e).__name__}: {e}[/red]")
        try:
            r = session.get(CIRCL_API_URL.format(cve=HC_TEST_CVE),
                            timeout=(10, 30))
            color = "green" if r.status_code == 200 else "red"
            info = ""
            if r.status_code == 200:
                try:
                    result = _circl_extract_all(r.json())
                    if result.has_data:
                        info += f"  CVSS={result.base_score} ({result.version})"
                    info += f"  EPSS={result.epss}"
                except Exception:
                    pass
            _CONSOLE.print(f"  CIRCL [{color}]HTTP {r.status_code}[/{color}]"
                            f"  len={len(r.content)}b{info}")
        except Exception as e:
            _CONSOLE.print(f"  CIRCL [red]ERROR "
                            f"{type(e).__name__}: {e}[/red]")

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
                        1 for v in d
                        if v.get("knownRansomwareCampaignUse") == "Known"
                    )
                except Exception:
                    pass
            _CONSOLE.print(f"  [{color}]HTTP {r.status_code}[/{color}]  "
                            f"записей: {cnt}  ransomware: {ransom}")
        except Exception as e:
            _CONSOLE.print(f"  [red]ERROR {type(e).__name__}: {e}[/red]")

        _CONSOLE.rule("[bold]Vulners[/bold]")
        if vulners_key:
            try:
                headers = {"X-Api-Key": vulners_key,
                           "Content-Type": "application/json"}
                payload = {"query": f"cvelist:{HC_TEST_CVE}", "size": 1}
                r = session.post(VULNERS_SEARCH_API, json=payload,
                                 headers=headers, timeout=(10, 30))
                color = "green" if r.status_code == 200 else "red"
                info = ""
                if r.status_code == 200:
                    try:
                        d = r.json()
                        cnt = len(d.get("data", {}).get("search") or [])
                        info = f"  result={d.get('result')}  записей={cnt}"
                    except Exception:
                        pass
                _CONSOLE.print(f"  [{color}]HTTP {r.status_code}[/{color}]"
                                f"{info}")
            except Exception as e:
                _CONSOLE.print(f"  [red]ERROR {type(e).__name__}: {e}[/red]")
        else:
            _CONSOLE.print("  [grey62]Vulners ключ не задан, пропуск[/grey62]")
    finally:
        session.close()


# =========================================================================
# 23. CLI
# =========================================================================
def _prompt_file() -> str:
    _CONSOLE.print("[bold]Введите путь к папке с отчётами "
                   "(.xls/.xlsx) или к отдельному файлу:[/bold]")
    _CONSOLE.print(f"[grey62]Enter — путь по умолчанию: {DEFAULT_PATH}"
                    f"[/grey62]")
    raw = input("Путь: ").strip()
    if not raw:
        return DEFAULT_PATH
    if raw.startswith('"') and raw.endswith('"'):
        raw = raw[1:-1]
    return raw


def _prompt_mode() -> str:
    _CONSOLE.print("\n[bold]Режим работы:[/bold]")
    _CONSOLE.print("1 — third-party (исключить Microsoft) — по умолчанию")
    _CONSOLE.print("2 — microsoft (только Microsoft)")
    _CONSOLE.print("3 — all (все CVE)")
    raw = input("Номер режима (1/2/3): ").strip()
    return MODES.get(raw, "third-party")


def _prompt_resume() -> bool:
    if not os.path.exists(PROGRESS_DB):
        return False
    _CONSOLE.print("\n[yellow]Найден progress предыдущего запуска.[/yellow]")
    raw = input("Возобновить? (y/n): ").strip().lower()
    return raw in ("y", "yes", "д", "да")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="CVE Analyzer v15")
    p.add_argument("--input", required=True,
                   help="Файл .xls/.xlsx или папка для рекурсивного обхода")
    p.add_argument("--output", required=True,
                   help="Выходной .xlsx (расширение обязательно, "
                        "формат — только OOXML)")
    p.add_argument("--mode", choices=["third-party", "microsoft", "all"])
    p.add_argument("--no-exploits", action="store_true")
    p.add_argument("--no-cisa", action="store_true")
    p.add_argument("--no-osv", action="store_true")
    p.add_argument("--no-circl", action="store_true")
    p.add_argument("--no-resume", action="store_true")
    p.add_argument("--no-msrc-legacy", action="store_true")
    p.add_argument("--enable-0day", action="store_true")
    p.add_argument("--min-cvss3", action="store_true")
    p.add_argument("--skip-healthcheck", action="store_true")
    p.add_argument("--force-all", action="store_true")
    p.add_argument("--secure", action="store_true",
                   help="Включить проверку TLS (по умолчанию выключена, "
                        "как в v14; включайте, если Python доверяет "
                        "корпоративному CA)")
    p.add_argument("--diagnose", action="store_true")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    if args.diagnose:
        run_diagnostics(insecure=not args.secure)
        return

    # Проверка --output: openpyxl не умеет .xls
    out_path = Path(args.output)
    if out_path.suffix.lower() not in (".xlsx", ".xlsm"):
        _CONSOLE.print(
            "[red]Выходной файл должен иметь расширение .xlsx или .xlsm:[/red] "
            f"{args.output}\n"
            "[grey62]openpyxl не умеет .xls. Вход может быть .xls, "
            "выход — только OOXML.[/grey62]"
        )
        sys.exit(2)

    input_file = args.input or _prompt_file()
    if not os.path.exists(input_file):
        _CONSOLE.print(f"[red]Путь не найден:[/red] {input_file}")
        sys.exit(2)
    if not Path(input_file).is_file() and not Path(input_file).is_dir():
        _CONSOLE.print(f"[red]Не файл и не папка:[/red] {input_file}")
        sys.exit(2)

    mode = args.mode or _prompt_mode()
    resume = False if args.no_resume else _prompt_resume()

    insecure = not args.secure
    if insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        log.info("TLS: проверка отключена (default). "
                 "Используйте --secure для проверки сертификатов.")

    cfg = Config(
        input_file=input_file,
        output_file=str(out_path),
        mode=mode,
        resume=resume,
        skip_healthcheck=args.skip_healthcheck,
        force_all=args.force_all,
        insecure=insecure,
        flags=SourceFlags(
            osv=not args.no_osv,
            circl=not args.no_circl,
            cisa=not args.no_cisa,
            msrc_legacy=not args.no_msrc_legacy,
            exploit_check=not args.no_exploits,
            enable_0day=args.enable_0day,
            min_cvss3=args.min_cvss3,
        ),
        secrets=Secrets(
            nvd_api_key=_load_secret("NVD_API_KEY"),
            github_token=_load_secret("GITHUB_TOKEN"),
            vulners_api_key=_load_secret("VULNERS_API_KEY"),
        ),
    )

    info = Table.grid(padding=(0, 2))
    info.add_column(style="grey62")
    info.add_column(style="bold")
    info.add_row("Вход:", cfg.input_file)
    info.add_row("Выход:", cfg.output_file)
    info.add_row("Режим:", cfg.mode)
    info.add_row("Эксплойты:", "ВКЛ" if cfg.flags.exploit_check else "ОТКЛ")
    info.add_row("CISA KEV:", "ВКЛ" if cfg.flags.cisa else "ОТКЛ")
    info.add_row("OSV:", "ВКЛ" if cfg.flags.osv else "ОТКЛ")
    info.add_row("CIRCL:", "ВКЛ" if cfg.flags.circl else "ОТКЛ")
    info.add_row("MSRC legacy:", "ВКЛ" if cfg.flags.msrc_legacy else "ОТКЛ")
    info.add_row("Только CVSS 3.x:", "ДА" if cfg.flags.min_cvss3 else "НЕТ")
    info.add_row("Resume:", "ДА" if cfg.resume else "НЕТ")
    info.add_row(
        "Insecure TLS:",
        "ДА (по умолчанию)" if cfg.insecure else "НЕТ (--secure)",
    )
    info.add_row("NVD key:", _fingerprint(cfg.secrets.nvd_api_key))
    info.add_row("GitHub token:", _fingerprint(cfg.secrets.github_token))
    info.add_row("Vulners key:", _fingerprint(cfg.secrets.vulners_api_key))
    _CONSOLE.print(Panel(info, title="[bold]CVE Analyzer v15[/bold]",
                          border_style="blue", box=box.ROUNDED))

    run_healthcheck(cfg)
    if cfg.disabled_sources and not cfg.force_all:
        active_critical = []
        if "NVD" not in cfg.disabled_sources:
            active_critical.append("NVD")
        if cfg.flags.osv and "OSV" not in cfg.disabled_sources:
            active_critical.append("OSV")
        if cfg.flags.circl and "CIRCL" not in cfg.disabled_sources:
            active_critical.append("CIRCL")
        if not active_critical:
            _CONSOLE.print("[red]Все источники критичности недоступны. "
                            "Отчёт будет строиться только на Kaspersky. "
                            "Продолжаем?[/red]")
            ans = input("Продолжить? (y/n): ").strip().lower()
            if ans not in ("y", "yes", "д", "да"):
                sys.exit(0)
    try:
        stats, top = run_pipeline(cfg)
    except Exception as e:
        log.critical("Критическая ошибка: %s", e, exc_info=True)
        _CONSOLE.print(f"[red]Критическая ошибка:[/red] {e}")
        sys.exit(1)
    print_final_report(stats, top, cfg)


if __name__ == "__main__":
    main()