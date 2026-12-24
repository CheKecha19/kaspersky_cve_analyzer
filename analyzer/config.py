# config.py
from __future__ import annotations

import atexit
import getpass
import hashlib
import logging
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Tuple

# =========================================================================
# 0. Секреты
# =========================================================================
SCRIPT_DIR = Path(__file__).resolve().parents[1]
_PROJECT_SECRETS_DIR = SCRIPT_DIR / ".config" / "cve-analyzer"
_HOME_SECRETS_DIR = Path.home() / ".config" / "cve-analyzer"

CACHE_DIR = SCRIPT_DIR / "cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

SECRETS_DIRS: Tuple[Path, ...] = (_PROJECT_SECRETS_DIR, _HOME_SECRETS_DIR)


KEY_NAMES = ("NVD_API_KEY", "CIRCL_API_KEY", "GITHUB_TOKEN", "VULNERS_API_KEY")
KEY_ORIGINS: dict[str, str] = {}


def init_key_directory() -> None:
    """Create missing key files safely; do not overwrite existing keys."""
    try:
        _PROJECT_SECRETS_DIR.mkdir(parents=True, exist_ok=True)
        for name in KEY_NAMES:
            if (_PROJECT_SECRETS_DIR / (name + ".txt")).exists():
                continue
            try:
                (_PROJECT_SECRETS_DIR / name).open("x", encoding="utf-8").close()
            except FileExistsError:
                pass
    except OSError:
        logging.getLogger("MAIN").warning("Не удалось создать папку ключей")


def _read_secret_file(path: Path) -> Optional[str]:
    try:
        data = path.read_bytes()
        raw = data.decode("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    except (OSError, UnicodeError):
        return None
    line = next((x.strip() for x in raw.splitlines() if x.strip() and not x.lstrip().startswith("#")), "")
    if not line:
        return None
    # Strip an assignment only when it names this key, not arbitrary "="
    # characters that may belong to a token.
    name = path.stem if path.suffix.lower() == ".txt" else path.name
    m = re.match(r"^\s*" + re.escape(name) + r"\s*[:=]\s*(.*)$", line, re.I)
    if m:
        line = m.group(1).strip()
    if len(line) >= 2 and line[0] == line[-1] and line[0] in ("'", '"'):
        line = line[1:-1].strip()
    return line or None


def _load_secret(
    env_name: str, *, required: bool = False, prompt: bool = False
) -> Optional[str]:
    KEY_ORIGINS.pop(env_name, None)
    v = os.getenv(env_name)
    if v and v.strip():
        KEY_ORIGINS[env_name] = "переменная окружения"
        return v.strip()
    for directory in SECRETS_DIRS:
        for filename in (env_name, env_name + ".txt"):
            cfg_file = directory / filename
            if cfg_file.is_file():
                value = _read_secret_file(cfg_file)
                if value:
                    KEY_ORIGINS[env_name] = str(cfg_file)
                    return value
    if prompt and sys.stdin.isatty():
        try:
            value = getpass.getpass(f"{env_name}: ").strip() or None
            if value:
                KEY_ORIGINS[env_name] = "ввод в терминале"
            return value
        except (EOFError, KeyboardInterrupt):
            return None
    if required:
        searched = "\n".join(f"  - {d / env_name} (или .txt)" for d in SECRETS_DIRS)
        raise SystemExit(
            f"Не задан секрет {env_name}.\n"
            f"Проверены пути:\n{searched}\n"
            "Положите значение в файл или задайте переменную окружения."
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
PROGRESS_DB = str(CACHE_DIR / "progress_v18_1.sqlite")
NVD_CACHE_DB = str(CACHE_DIR / "nvd_cache_v15.sqlite")
OSV_CACHE_DB = str(CACHE_DIR / "osv_cache_v17.sqlite")
CIRCL_CACHE_DB = str(CACHE_DIR / "circl_cache_v17.sqlite")
CISA_CACHE_DB = str(CACHE_DIR / "cisa_kev_cache_v15.sqlite")
MSRC_CACHE_DB = str(CACHE_DIR / "msrc_cache_v17.sqlite")

MODES = {"1": "third-party", "2": "microsoft", "3": "all"}
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
OSV_API_URL = "https://api.osv.dev/v1/vulns/{cve}"
CIRCL_API_URL = "https://vulnerability.circl.lu/api/vulnerability/{cve}"
CIRCL_LEGACY_URL = "https://cve.circl.lu/api/cve/{cve}"
MSRC_PROVIDER_META = "https://msrc.microsoft.com/csaf/provider-metadata.json"
MSRC_CVRF_API = "https://api.msrc.microsoft.com/cvrf/v3.0/Updates('{cve}')"
MSRC_SUG_API = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/{cve}"
MS_CATALOG_SEARCH = "https://catalog.update.microsoft.com/Search.aspx?q={kb}"
VULNERS_402 = "HTTP 402 — проверьте баланс и доступ к API на вашем тарифе"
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
    circl_api_key: Optional[str] = None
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
    insecure: bool = False

    http: HttpPolicy = field(default_factory=HttpPolicy)
    cache: CachePolicy = field(default_factory=CachePolicy)
    flags: SourceFlags = field(default_factory=SourceFlags)
    secrets: Secrets = field(default_factory=Secrets)

    exploit_delay: float = 0.55
    msrc_delay: float = 0.65
    batch_size: int = 100
    summary_file: str = ""

    exploit_timeout: Tuple[float, float] = (5.2, 7.8)
    msrc_timeout: Tuple[float, float] = (6.5, 19.5)
    cisa_timeout: Tuple[float, float] = (13.0, 78.0)
    healthcheck_timeout: Tuple[float, float] = (4.0, 8.0)

    source_failure_threshold: int = 2
    flush_every_rows: int = 25
    progress_every: int = 10
    flush_interval_sec: float = 60.0

    profile: str = "full"
    snapshot_seconds: float = 120.0
    disabled_sources: set = field(default_factory=set)

    def apply_profile(self):
        """Keep the original vendor filter separate from the source profile."""
        if self.profile == "fast":
            from dataclasses import replace
            self.flags = replace(
                self.flags, osv=False, exploit_check=False,
                msrc_legacy=False, enable_0day=False,
            )
            self.disabled_sources.update(
                {"MSRC", "OSV", "GitHub", "ExploitDB", "PacketStorm", "0day"}
            )
