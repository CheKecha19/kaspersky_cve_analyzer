# detail.py
from __future__ import annotations

import os
import time
from enum import IntEnum
from typing import Any, Dict, List

from openpyxl import Workbook, load_workbook
from openpyxl.styles import PatternFill

from .config import xl_log
from .files import save_atomic, set_literal

HEADERS = [
    "Узел",
    "CVE-идентификатор",
    "Заголовок уязвимости",
    "Дата публикации",
    "Обнаружено вендором",
    "Первый эксплойт (MSRC)",
    "Kaspersky — критичность",
    "NVD — CVSS score",
    "NVD — критичность",
    "MSRC — CVSS",
    "Exploitability",
    "Impact",
    "OSV — критичность",
    "CIRCL — критичность",
    "CVSS score",
    "Итоговая критичность",
    "EPSS",
    "Приоритет",
    "Требует внимания",
    "Действие",
    "Источники данных",
    "Затронутый пакет",
    "Уязвим с версии",
    "Исправлено в версии",
    "Наличие exploit/workaround",
    "Ссылки на эксплойты",
    "Ссылки на патч",
    "CISA KEV",
    "CISA Due Date",
    "CISA Required Action",
    "Ransomware",
    "MSRC — дата",
    "MSRC — KB",
    "MSRC — статья",
    "MSRC — download",
    "MSRC — продукт",
    "MSRC ID",
    "Статус MSRC",
    "Дата обнаружения",
    "Дата устранения",
    "Комментарий (ПО)",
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
    "A": 22,
    "B": 17,
    "C": 45,
    "D": 20,
    "E": 20,
    "F": 20,
    "G": 20,
    "H": 12,
    "I": 16,
    "J": 12,
    "K": 14,
    "L": 10,
    "M": 16,
    "N": 16,
    "O": 12,
    "P": 18,
    "Q": 10,
    "R": 10,
    "S": 16,
    "T": 34,
    "U": 26,
    "V": 22,
    "W": 16,
    "X": 18,
    "Y": 35,
    "Z": 55,
    "AA": 55,
    "AB": 10,
    "AC": 14,
    "AD": 40,
    "AE": 12,
    "AF": 18,
    "AG": 14,
    "AH": 42,
    "AI": 42,
    "AJ": 30,
    "AK": 14,
    "AL": 12,
    "AM": 18,
    "AN": 24,
    "AO": 32,
}


class ExcelWriter:
    def __init__(self, path: str, flush_interval_sec: float = 60.0):
        self.path = path
        self.flush_interval_sec = flush_interval_sec
        self._dirty = 0
        self._last_save = time.monotonic()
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
            set_literal(self.ws.cell(row=self.current_row, column=col_idx), value)
        self.current_row += 1
        self._dirty += 1
        if time.monotonic() - self._last_save >= self.flush_interval_sec:
            self.flush()

    def flush(self, force: bool = False) -> None:
        if not force and self._dirty == 0:
            return
        try:
            save_atomic(self.wb, self.path)
            self._dirty = 0
            self._last_save = time.monotonic()
        except Exception as e:
            xl_log.error("Не сохранить '%s': %s", self.path, e)
            raise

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
                "critical": PatternFill(
                    start_color="FF0000", end_color="FF0000", fill_type="solid"
                ),
                "high": PatternFill(
                    start_color="FFA500", end_color="FFA500", fill_type="solid"
                ),
                "medium": PatternFill(
                    start_color="FFFF00", end_color="FFFF00", fill_type="solid"
                ),
                "low": PatternFill(
                    start_color="00FF00", end_color="00FF00", fill_type="solid"
                ),
                "na": PatternFill(
                    start_color="CCCCCC", end_color="CCCCCC", fill_type="solid"
                ),
                "kev": PatternFill(
                    start_color="FF00FF", end_color="FF00FF", fill_type="solid"
                ),
                "exploit": PatternFill(
                    start_color="FF6600", end_color="FF6600", fill_type="solid"
                ),
                "p1": PatternFill(
                    start_color="B22222", end_color="B22222", fill_type="solid"
                ),
                "ransom": PatternFill(
                    start_color="8B0000", end_color="8B0000", fill_type="solid"
                ),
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
        raise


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
                save_atomic(wb, path)
                return
            sorted_apps = sorted(app_to_hosts.keys())
            hosts_lists = {app: sorted(app_to_hosts[app]) for app in sorted_apps}
            max_hosts = max(len(h) for h in hosts_lists.values())
            for col_idx, app in enumerate(sorted_apps, start=1):
                set_literal(ws.cell(row=1, column=col_idx), app)
            for row_idx in range(max_hosts):
                row_values = []
                for app in sorted_apps:
                    hosts = hosts_lists[app]
                    row_values.append(hosts[row_idx] if row_idx < len(hosts) else None)
                for idx, value in enumerate(row_values, 1):
                    if value is not None:
                        set_literal(ws.cell(row_idx + 2, idx), value)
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
        raise
