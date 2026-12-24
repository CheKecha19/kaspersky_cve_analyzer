# summary.py
from __future__ import annotations

from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, Side
from openpyxl.utils import get_column_letter

from .detail import Col
from .files import save_atomic, set_literal
from .severity import score_to_severity

SHORT_HEADERS = (
    "Узел",
    "CVE-идентификатор",
    "Дата публикации информации об уязвимости",
    "Оценка уязвимости CVSSv3",
    "Оценка критичности согласно CVSSv3",
    "Оценка критичности согласно внутренней методики",
    "Наличие exploit/workaround",
    "Дата обнаружения",
    "Дата устранения (фактическая или запланированная)",
    "Комментарий",
)


def cvss3(sources):
    """Only a score carrying a v3 version or a v3 vector belongs in column D."""
    circ = sources.circl
    candidates = [
        (sources.nvd.version, sources.nvd.base_score),
        (circ.version_v3, circ.score_v3),
        (sources.osv.version, sources.osv.base_score),
        (sources.msrc.version_v3, sources.msrc.msrc_cvss),
        (sources.vulners.get("version_v3"), sources.vulners.get("score_v3")),
    ]
    for ver in ("3.1", "3.0", "3.x", "3"):
        for version, score in candidates:
            if version == ver and isinstance(score, (float, int)) and 0 <= score <= 10:
                return float(score)
    return None


def presence(sources, exploit, derived):
    labels = []
    tags = {str(t).casefold() for t in sources.nvd.tags}
    if (
        derived.has_exploit
        or (exploit and exploit.found_sources)
        or sources.vulners.get("exploit_refs")
    ):
        labels.append("Выявлен эксплойт")
    elif derived.is_kev:
        labels.append("Эксплуатация подтверждена (KEV)")
    if (
        tags & {"workaround", "workarounds"}
        or sources.circl.workaround
        or sources.msrc.workaround
    ):
        labels.append("Есть обходное решение")
    if labels:
        return ", ".join(labels)
    if exploit is None:
        return "Не проверено"
    if not exploit.checked or not (set(exploit.checked) - set(exploit.errors)):
        return "Нет данных"
    if exploit.errors:
        return "Не выявлен (проверка неполная)"
    return "Не выявлен"


def summary_row(row, sources, exploit, derived):
    score = cvss3(sources)
    return [
        row[Col.HOST],
        row[Col.CVE],
        row[Col.PUBLISHED],
        score,
        score_to_severity(score),
        derived.combined_sev,
        presence(sources, exploit, derived),
        row[Col.DETECTION_DATE],
        None,
        row[Col.COMMENT],
    ]


def write_summary(path, rows):
    book = Workbook()
    sheet = book.active
    sheet.title = "уязвимости"
    sheet.freeze_panes = "C2"
    widths = (38, 24, 24, 19, 23, 26, 30, 18, 27, 45)
    for i, w in enumerate(widths, 1):
        sheet.column_dimensions[get_column_letter(i)].width = w
    thin = Side(style="thin", color="000000")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    center = Alignment(horizontal="center", vertical="center", wrap_text=True)
    font = Font(name="Calibri", size=10)
    for n, raw in enumerate([SHORT_HEADERS, *rows], 1):
        sheet.row_dimensions[n].height = (
            58 if n == 1 else min(400, max(35, 16 * (len(raw[0] or "") // 30 + 1)))
        )
        for i, value in enumerate(raw, 1):
            cell = sheet.cell(n, i)
            cell.font, cell.alignment, cell.border = font, center, border
            if n > 1 and i in (3, 8):
                if value and value != "N/A":
                    value = datetime.fromisoformat(value)
                cell.number_format = "dd.mm.yyyy h:mm" if i == 3 else "dd.mm.yyyy"
            if n > 1 and i == 4:
                cell.number_format = "0.0"
            set_literal(cell, value)
    sheet.auto_filter.ref = sheet.dimensions
    save_atomic(book, path)
    book.close()
