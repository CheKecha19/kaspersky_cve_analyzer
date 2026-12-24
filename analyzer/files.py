# files.py
from __future__ import annotations

import argparse
import shutil
from pathlib import Path
from tempfile import NamedTemporaryFile


def set_literal(cell, value):
    """Prevent formulas and silent truncation of a long host list."""
    if isinstance(value, str) and len(value) > 32767:
        raise ValueError(f"{cell.coordinate}: превышен предел Excel 32767 символов")
    cell.value = value
    if isinstance(value, str):
        cell.data_type = "s"


def backup_report(path):
    """Keep the previous workbook, including edits made by hand."""
    path = Path(path)
    if path.exists():
        shutil.copy2(path, path.with_suffix(path.suffix + ".bak"))


def save_atomic(book, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False, suffix=".tmp") as f:
        temp = Path(f.name)
    try:
        book.save(temp)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def output_paths(input_file, mode, output, summary):
    src = Path(input_file).resolve()
    name = src.name if src.is_dir() else src.stem
    full = Path(output).resolve() if output else src.parent / f"{name}_{mode}.xlsx"
    short = (
        Path(summary).resolve()
        if summary
        else full.with_name(full.stem + "_summary.xlsx")
    )
    if full.suffix.lower() not in (".xlsx", ".xlsm") or short.suffix.lower() != ".xlsx":
        raise SystemExit(
            "Полный отчёт должен иметь расширение .xlsx или .xlsm, краткий — .xlsx"
        )
    if len({src, full, short}) != 3 or full.is_dir() or short.is_dir():
        raise SystemExit("Вход и два выходных файла должны иметь разные пути.")
    return full, short


def batch_size(value):
    count = int(value)
    if not 1 <= count <= 100:
        raise argparse.ArgumentTypeError("размер пакета от 1 до 100")
    return count
