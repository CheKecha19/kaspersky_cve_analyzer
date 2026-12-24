# cli.py
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import urllib3
from rich import box
from rich.panel import Panel
from rich.table import Table

from .config import (
    CACHE_DIR,
    DEFAULT_PATH,
    MODES,
    PROGRESS_DB,
    Config,
    Secrets,
    SourceFlags,
    _fingerprint,
    KEY_NAMES, KEY_ORIGINS, init_key_directory,
    _load_secret,
    log,
    setup_logging,
)
from .dashboard import _CONSOLE, print_final_report
from .diagnostics import run_diagnostics
from .files import batch_size, output_paths
from .health import run_healthcheck
from .pipeline import run_pipeline
from .traffic import traffic


def _prompt_file() -> str:
    _CONSOLE.print(
        "[bold]Введите путь к папке с отчётами "
        "(.xls/.xlsx) или к отдельному файлу:[/bold]"
    )
    _CONSOLE.print(f"[grey62]Enter — путь по умолчанию: {DEFAULT_PATH}[/grey62]")
    raw = input("Путь к файлу: ").strip()
    if not raw:
        return DEFAULT_PATH
    if raw.startswith('"') and raw.endswith('"'):
        raw = raw[1:-1]
    return raw


def _prompt_mode() -> str:
    _CONSOLE.print("\n[bold]Фильтр производителей:[/bold]")
    _CONSOLE.print("1 — third-party (исключить Microsoft) — по умолчанию")
    _CONSOLE.print("2 — microsoft (только Microsoft)")
    _CONSOLE.print("3 — all (все CVE)")
    raw = input("Номер режима (1/2/3): ").strip()
    return MODES.get(raw, "third-party")


def _prompt_profile() -> str:
    _CONSOLE.print("\n[bold]Глубина анализа:[/bold]")
    _CONSOLE.print("1 — Быстрый: CISA, NVD, CIRCL, Vulners (по умолчанию)")
    _CONSOLE.print("2 — Полный: все источники")
    raw = input("Номер режима (1/2): ").strip()
    return "full" if raw == "2" else "fast"


def _prompt_resume() -> bool:
    if not os.path.exists(PROGRESS_DB):
        return False
    _CONSOLE.print(
        "\n[yellow]Найден сохранённый прогресс предыдущего запуска.[/yellow]"
    )
    try:
        raw = input("Возобновить? (y/n): ").strip().lower()
    except EOFError:
        return False
    return raw in ("y", "yes", "д", "да")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="CVE Analyzer v18.1")
    p.add_argument("--input", help="Файл .xls/.xlsx или папка для рекурсивного обхода")
    p.add_argument(
        "--output",
        help="Выходной .xlsx (расширение обязательно, формат — только OOXML)",
    )
    p.add_argument("--mode", choices=["third-party", "microsoft", "all"])
    p.add_argument("--profile", choices=["fast", "full"],
                   help="Быстрый или полный анализ")
    p.add_argument("--snapshot-seconds", type=float, default=120,
                   help="Интервал сохранения промежуточного отчёта, 0 — только итог")
    p.add_argument("--healthcheck", action="store_true",
                   help="Выполнить отдельную проверку до начала анализа")
    p.add_argument("--no-0day", action="store_true")
    p.add_argument("--no-exploits", action="store_true")
    p.add_argument(
        "--no-vulners",
        action="store_true",
        help="Не обращаться к Vulners, даже если настроен ключ",
    )
    p.add_argument("--no-cisa", action="store_true")
    p.add_argument("--no-osv", action="store_true")
    p.add_argument("--no-circl", action="store_true")
    resume = p.add_mutually_exclusive_group()
    resume.add_argument("--no-resume", action="store_true")
    p.add_argument("--no-msrc-legacy", action="store_true")
    p.add_argument("--enable-0day", action="store_true")
    p.add_argument("--min-cvss3", action="store_true")
    p.add_argument("--skip-healthcheck", action="store_true")
    p.add_argument("--force-all", action="store_true")
    tls = p.add_mutually_exclusive_group()
    tls.add_argument(
        "--secure", action="store_true", help="Проверять TLS (по умолчанию)"
    )
    tls.add_argument(
        "--insecure", action="store_true", help="Отключить проверку сертификатов"
    )
    p.add_argument(
        "--batch-size",
        type=batch_size,
        default=100,
        help="NVD, CIRCL и Vulners, 1–100 CVE",
    )
    p.add_argument("--summary-output", help="Путь к краткому отчёту .xlsx")
    resume.add_argument("--resume", action="store_true", help="Возобновить без вопроса")
    p.add_argument("--diagnose", action="store_true")
    p.add_argument("--check-keys", action="store_true", help="Проверить файлы ключей без сети")
    return p.parse_args()


def _key_label(name, value):
    if not value:
        return "не найден"
    return f"загружен (SHA256: {_fingerprint(value)}), {KEY_ORIGINS.get(name, 'источник неизвестен')}"


def main() -> None:
    args = parse_args()
    setup_logging()
    traffic.reset()
    init_key_directory()
    if args.check_keys:
        for name in KEY_NAMES:
            val = _load_secret(name)
            _CONSOLE.print(f"{name}: " + _key_label(name, val), markup=False)
        return
    if args.diagnose:
        run_diagnostics(insecure=args.insecure, skip_vulners=args.no_vulners)
        traffic.report(_CONSOLE, CACHE_DIR / "diagnostics_stats.json")
        return

    input_file = args.input or _prompt_file()
    if not os.path.exists(input_file):
        _CONSOLE.print(f"[red]Путь не найден:[/red] {input_file}")
        sys.exit(2)
    if not Path(input_file).is_file() and not Path(input_file).is_dir():
        _CONSOLE.print(f"[red]Не файл и не папка:[/red] {input_file}")
        sys.exit(2)

    mode = args.mode or _prompt_mode()
    profile = args.profile or ("full" if args.input and args.mode else _prompt_profile())
    if not 0 <= args.snapshot_seconds < float("inf"):
        raise SystemExit("Некорректный интервал сохранения")
    out_path, summary_path = output_paths(
        input_file, mode, args.output, args.summary_output
    )
    resume = not args.no_resume and (
        args.resume
        or (not (args.input and args.mode and args.output) and _prompt_resume())
    )

    insecure = args.insecure
    if insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        log.info(
            "TLS: проверка отключена (--insecure). "
            "Используйте --secure для проверки сертификатов."
        )

    cfg = Config(
        input_file=input_file,
        output_file=str(out_path),
        summary_file=str(summary_path),
        batch_size=args.batch_size,
        mode=mode,
        resume=resume,
        skip_healthcheck=args.skip_healthcheck or not args.healthcheck,
        profile=profile,
        snapshot_seconds=args.snapshot_seconds,
        force_all=args.force_all,
        insecure=insecure,
        flags=SourceFlags(
            osv=not args.no_osv,
            circl=not args.no_circl,
            cisa=not args.no_cisa,
            msrc_legacy=not args.no_msrc_legacy,
            exploit_check=not args.no_exploits,
            enable_0day=(args.enable_0day or profile == "full") and not args.no_0day,
            min_cvss3=args.min_cvss3,
        ),
        secrets=Secrets(
            circl_api_key=_load_secret("CIRCL_API_KEY"),
            nvd_api_key=_load_secret("NVD_API_KEY"),
            github_token=_load_secret("GITHUB_TOKEN"),
            vulners_api_key=None
            if args.no_vulners
            else _load_secret("VULNERS_API_KEY"),
        ),
    )

    cfg.apply_profile()
    if args.no_vulners:
        cfg.disabled_sources.add("Vulners")
    info = Table.grid(padding=(0, 2))
    info.add_column(style="grey62")
    info.add_column(style="bold")
    info.add_row("Вход:", cfg.input_file)
    info.add_row("Полный отчёт:", cfg.output_file)
    info.add_row("Краткий отчёт:", cfg.summary_file)
    info.add_row("Фильтр:", cfg.mode)
    info.add_row("Режим:", "Быстрый" if cfg.profile == "fast" else "Полный")
    info.add_row("Эксплойты:", "ВКЛ" if cfg.flags.exploit_check else "ОТКЛ")
    info.add_row("CISA KEV:", "ВКЛ" if cfg.flags.cisa else "ОТКЛ")
    info.add_row("OSV:", "ВКЛ" if cfg.flags.osv else "ОТКЛ")
    info.add_row("CIRCL:", "ВКЛ" if cfg.flags.circl else "ОТКЛ")
    info.add_row("MSRC legacy:", "ВКЛ" if cfg.flags.msrc_legacy else "ОТКЛ")
    info.add_row("Только CVSS 3.x:", "ДА" if cfg.flags.min_cvss3 else "НЕТ")
    info.add_row("Resume:", "ДА" if cfg.resume else "НЕТ")
    info.add_row(
        "Insecure TLS:",
        "ДА (--insecure)" if cfg.insecure else "НЕТ",
    )
    info.add_row("CIRCL key:", _key_label("CIRCL_API_KEY", cfg.secrets.circl_api_key))
    info.add_row("NVD key:", _key_label("NVD_API_KEY", cfg.secrets.nvd_api_key))
    info.add_row("GitHub token:", _key_label("GITHUB_TOKEN", cfg.secrets.github_token))
    info.add_row("Vulners key:", _key_label("VULNERS_API_KEY", cfg.secrets.vulners_api_key))
    _CONSOLE.print(
        Panel(
            info,
            title="[bold]CVE Analyzer v18.1[/bold]",
            border_style="blue",
            box=box.ROUNDED,
        )
    )

    if cfg.profile == "fast":
        _CONSOLE.print("FAST: пакетная обработка без автоматических одиночных запросов CIRCL.")
    run_healthcheck(cfg)
    if not cfg.skip_healthcheck:
        (CACHE_DIR / "health_stats.json").write_text(
            json.dumps(traffic.snapshot(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    traffic.reset()
    if cfg.disabled_sources and not cfg.force_all:
        active_critical = []
        if "NVD" not in cfg.disabled_sources:
            active_critical.append("NVD")
        if cfg.flags.osv and "OSV" not in cfg.disabled_sources:
            active_critical.append("OSV")
        if cfg.flags.circl and "CIRCL" not in cfg.disabled_sources:
            active_critical.append("CIRCL")
        if not active_critical:
            _CONSOLE.print(
                "[red]Все источники критичности недоступны. "
                "Отчёт будет строиться только на Kaspersky. "
                "Продолжаем?[/red]"
            )
            ans = input("Продолжить? (y/n): ").strip().lower()
            if ans not in ("y", "yes", "д", "да"):
                sys.exit(0)
    try:
        stats, top = run_pipeline(cfg)
    except Exception as e:
        log.critical("Критическая ошибка: %s", e, exc_info=True)
        _CONSOLE.print(f"[red]Критическая ошибка:[/red] {e}")
        sys.exit(1)
    if not stats:
        sys.exit(1)
    stats["rate_limited"] = sum(
        row["http_429"] for row in traffic.snapshot()["sources"].values()
    )
    print_final_report(stats, top, cfg)
    (CACHE_DIR / "source_progress.json").write_text(
        json.dumps(stats.get("source_progress", {}), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    traffic.report(_CONSOLE, CACHE_DIR / "source_stats.json")
    if stats.get("interrupted"):
        sys.exit(130)
    if stats.get("errors"):
        sys.exit(1)
