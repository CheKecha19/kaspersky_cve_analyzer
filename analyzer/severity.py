# severity.py
from __future__ import annotations

from typing import Any

import pandas as pd

_SEV_NUM = {"None": 0, "Info": 1, "Low": 2, "Medium": 3, "High": 4, "Critical": 5}
_NUM_SEV = {v: k for k, v in _SEV_NUM.items()}
_SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info", "None", "N/A"]

SEVERITY_MAP = {
    "критическое": "Critical",
    "критический": "Critical",
    "критичная": "Critical",
    "критично": "Critical",
    "высокий": "High",
    "высокая": "High",
    "высокое": "High",
    "средний": "Medium",
    "средняя": "Medium",
    "среднее": "Medium",
    "низкий": "Low",
    "низкая": "Low",
    "низкое": "Low",
    "информационный": "Info",
    "информационная": "Info",
    "информационное": "Info",
    "инфо": "Info",
    "неизвестно": "N/A",
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "information": "Info",
    "informational": "Info",
    "none": "None",
    "n/a": "N/A",
    "na": "N/A",
    "unknown": "N/A",
    "": "N/A",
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
