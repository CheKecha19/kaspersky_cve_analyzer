# osv.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import requests

from .cache import SqliteCache
from .config import OSV_API_URL, Config, fb_log
from .http import http_get
from .severity import score_to_severity
from .traffic import traffic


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
        pr_map = {
            "N": {"U": 0.85, "C": 0.85},
            "L": {"U": 0.62, "C": 0.68},
            "H": {"U": 0.27, "C": 0.5},
        }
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
                if "introduced" in event and event["introduced"] not in ("0", "N/A"):
                    introduced_values.append(event["introduced"])
                if "fixed" in event:
                    fixed_values.append(event["fixed"])
    introduced = (
        ", ".join(sorted(set(introduced_values))[:3]) if introduced_values else "N/A"
    )
    fixed = ", ".join(sorted(set(fixed_values))[:3]) if fixed_values else "N/A"
    return package_name, introduced, fixed


def osv_lookup(
    cve_id: str, session: requests.Session, config: Config, cache: SqliteCache
) -> OsvResult:
    if "OSV" in config.disabled_sources:
        return OsvResult()
    cached = cache.get(cve_id)
    if cached:
        traffic.hits["OSV"] += 1
        return OsvResult(**cached)
    missing_key = "missing:" + cve_id
    if cache.get(missing_key, max_age=86400):
        traffic.hits["OSV"] += 1
        return OsvResult()
    url = OSV_API_URL.format(cve=cve_id)
    resp = http_get(
        session,
        url,
        timeout=config.http.timeout,
        retries=2,
        policy=config.http,
        logger=fb_log,
    )
    if resp is not None and resp.status_code == 404:
        cache.set(missing_key, {"not_found": True})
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
        if (
            severity_type == "CVSS_V3"
            and isinstance(score_or_vector, str)
            and score_or_vector.startswith("CVSS:3")
        ):
            parsed = _parse_cvss_vector_score(score_or_vector)
            if parsed is not None:
                score = parsed
                version = (
                    "3.1"
                    if "CVSS:3.1" in score_or_vector
                    else "3.0"
                    if "CVSS:3.0" in score_or_vector
                    else "3.x"
                )
                break
        if severity_type == "CVSS_V3" and isinstance(score_or_vector, (int, float)):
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
    traffic.records["OSV"] += 1
    cache.set(cve_id, result.__dict__)
    return result
