# inputs.py
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from .config import log
from .severity import normalize_severity, sev_to_num


def _header_key(value: Any) -> str:
    """Сопоставить варианты заголовка, включая суффиксы Excel и pandas."""
    header = " ".join(str(value).replace("\ufeff", "").split()).casefold()
    return re.sub(r"\.\d+$", "", header).strip()


def find_column_name(df: pd.DataFrame, candidates: List[str]) -> Optional[str]:
    lowered = {_header_key(c): c for c in df.columns}
    for cand in candidates:
        key = _header_key(cand)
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
        candidates_cve = CANONICAL_COLUMNS["CVE"]
        candidates_sev = CANONICAL_COLUMNS["Severity"]
        for idx, sheet in enumerate(excel.sheet_names):
            try:
                probe = excel.parse(sheet_name=sheet, nrows=10)
                cve_col = find_column_name(probe, candidates_cve)
                sev_col = find_column_name(probe, candidates_sev)
                if cve_col and sev_col:
                    log.info(
                        "Лист с CVE: '%s' (cve='%s', sev='%s')", sheet, cve_col, sev_col
                    )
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
    "CVE": [
        "CVE ID",
        "CVE_ID",
        "CVE-ID",
        "CVE",
        "Vulnerability entry ID",
        "Vulnerability ID",
    ],
    "Severity": [
        "Severity level",
        "Severity",
        "Level",
        "Criticality",
        "Уровень критичности",
        "Критичность",
    ],
    "Vendor": [
        "Vendor name",
        "Vendor",
        "Vendor_Name",
        "Производитель",
        "Название поставщика",
        "Вендор",
        "Поставщик",
    ],
    "Device": [
        "Device name",
        "Device",
        "Host",
        "Hostname",
        "Хост",
        "Узел",
        "Устройство",
        "Имя устройства",
    ],
    "Application": [
        "Application name",
        "Application",
        "App",
        "ПО",
        "Приложение",
        "Наименование ПО",
        "Название приложения",
    ],
}


def collect_input_files(root: str, excluded=()) -> List[Path]:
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
    files.extend(
        f
        for f in p.rglob("*")
        if f.is_file() and f.suffix.lower() in {".xls", ".xlsx", ".xlsm"}
    )

    by_stem: Dict[Path, Path] = {}
    for f in files:
        if f.name.startswith("~$") or f.resolve() in excluded:
            continue
        key = f.with_suffix("").resolve()
        cur = by_stem.get(key)
        if cur is None or f.suffix.lower() in (".xlsx", ".xlsm"):
            by_stem[key] = f
    return sorted(by_stem.values())


def _canonicalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Собрать по одной серии на поле до объединения файлов.

    Доступ по позиции работает даже с одинаковыми заголовками. Для CVE
    учитываем все идентификаторы, для прочих полей — первое непустое
    значение в порядке CANONICAL_COLUMNS.
    """
    positions: dict[str, list[int]] = {}
    for pos, name in enumerate(df.columns):
        positions.setdefault(_header_key(name), []).append(pos)

    result = {}
    for field, aliases in CANONICAL_COLUMNS.items():
        indices = [
            i for alias in aliases for i in positions.get(_header_key(alias), [])
        ]
        if not indices:
            continue
        if len(indices) > 1:
            log.info(
                "Колонки %s объединены в %s", [df.columns[i] for i in indices], field
            )
        values = df.iloc[:, indices[0]].astype("string").str.strip()
        for idx in indices[1:]:
            fallback = df.iloc[:, idx].astype("string").str.strip()
            if field == "CVE":
                values = values.fillna("").str.cat(fallback.fillna(""), sep=" ")
            else:
                values = values.mask(values.isna() | values.eq(""), fallback)
        result[field] = values
    return pd.DataFrame(result, index=df.index)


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
        if "CVE" not in df:
            log.warning("'%s': колонка CVE не найдена после нормализации, пропуск", f)
            continue
        df["__source_file"] = str(f)
        frames.append(df)
        log.info("'%s': лист '%s', %d строк", f.name, sheet, len(df))

    if not frames:
        raise SystemExit("Ни одного файла с CVE-колонками не найдено")

    merged = pd.concat(frames, ignore_index=True, sort=False)
    log.info("Объединено: %d файл(ов), %d строк всего", len(frames), len(merged))
    return merged


def _is_microsoft_vendor(vendor_value: Any) -> bool:
    if vendor_value is None or (
        isinstance(vendor_value, float) and pd.isna(vendor_value)
    ):
        return False
    return "microsoft" in str(vendor_value).lower()


def extract_cves(raw: Any) -> list[str]:
    if raw is None or (isinstance(raw, float) and pd.isna(raw)):
        return []
    s = str(raw)
    s = s.replace("\xa0", " ").replace("\u202f", " ").replace("\u2009", " ")
    s = s.replace("\u2011", "-").replace("\u2010", "-").replace("\u2013", "-")
    return list(dict.fromkeys(re.findall(r"CVE-[0-9]{4}-[0-9]{4,}", s.upper())))


def _collect_app_hosts(
    df: pd.DataFrame, app_col: Optional[str], dev_col: Optional[str]
) -> Dict[str, set]:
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


def _build_cve_index(
    df: pd.DataFrame,
    cve_col: str,
    vendor_col: Optional[str],
    device_col: Optional[str],
    app_col: Optional[str],
    severity_col: Optional[str],
) -> Dict[str, dict]:
    index: Dict[str, dict] = {}
    columns = list(df.columns)
    cve_idx = columns.index(cve_col)
    vendor_idx = columns.index(vendor_col) if vendor_col else None
    device_idx = columns.index(device_col) if device_col else None
    app_idx = columns.index(app_col) if app_col else None
    severity_idx = columns.index(severity_col) if severity_col else None

    for row in df.itertuples(index=False, name=None):
        cve_ids = extract_cves(row[cve_idx])
        if not cve_ids:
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
        for cve_id in cve_ids:
            entry = index.setdefault(
                cve_id,
                {
                    "devices": set(),
                    "applications": set(),
                    "vendor": vendor,
                    "is_microsoft": False,
                    "kaspersky_severity": severity_norm,
                    "kaspersky_severity_raw": severity_raw,
                },
            )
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
