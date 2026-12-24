# dashboard.py
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .config import Config
from .severity import _SEV_ORDER
from .statistics import _init_contribution_stats, _init_source_stats

_CONSOLE = Console()
_DASH_STATE: Dict[str, Any] = {"start": None}


def _sev_style(sev: str) -> str:
    return {
        "Critical": "bold red",
        "High": "bold dark_orange",
        "Medium": "bold yellow",
        "Low": "bold green",
        "Info": "bold cyan",
        "None": "grey62",
        "N/A": "grey39",
    }.get(sev, "white")


def render_dashboard(
    stats: dict,
    processed: int,
    total: int,
    mode: str,
    elapsed: float,
    current_cve: str = "",
    disabled_sources: Optional[set] = None,
) -> Group:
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
    bar = (
        "[cyan]" + "█" * filled + "[/cyan]"
        "[grey30]" + "░" * (bar_w - filled) + "[/grey30]"
    )
    head_text = (
        f"{bar}  [bold]{processed}/{total}[/bold]  "
        f"[bold cyan]{pct * 100:5.1f}%[/bold cyan]   "
        f"[grey62]прошло: {fmt_time(elapsed)}  ·  "
        f"осталось: ~{fmt_time(remain)}  ·  "
        f"{rate:.2f} с/CVE[/grey62]"
    )
    if current_cve:
        head_text += f"\n[grey62]последняя:[/grey62] [bold]{current_cve}[/bold]"
    progress_panel = Panel(
        Text.from_markup(head_text),
        title=f"[bold white on blue] {mode} [/bold white on blue]",
        border_style="blue",
        box=box.ROUNDED,
    )
    by_src = stats.get("by_source", _init_source_stats())
    table = Table(
        title="[bold]Критичность по источникам[/bold]",
        box=box.SIMPLE_HEAVY,
        header_style="bold white on grey23",
        title_style="bold cyan",
        pad_edge=False,
    )
    table.add_column("Источник", style="bold", min_width=12)
    for sev in _SEV_ORDER:
        table.add_column(sev, justify="right", style=_sev_style(sev), min_width=7)
    table.add_column("Всего", justify="right", style="bold", min_width=8)
    for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC", "Итоговая"):
        is_disabled = src in (disabled_sources or set())
        counts = by_src.get(src, {sev: 0 for sev in _SEV_ORDER})
        total_found = sum(counts.get(sev, 0) for sev in _SEV_ORDER if sev != "N/A")
        row_values = (
            [src] + [str(counts.get(sev, 0)) for sev in _SEV_ORDER] + [str(total_found)]
        )
        style = "dim" if is_disabled else ("bold" if src == "Итоговая" else None)
        if is_disabled:
            row_values[0] = f"{src} (выкл)"
        table.add_row(*row_values, style=style)

    contrib_tbl = Table(
        title="[bold]Вклад в итоговую оценку[/bold]",
        box=box.SIMPLE_HEAVY,
        header_style="bold white on grey23",
        title_style="bold cyan",
        pad_edge=False,
    )
    contrib_tbl.add_column("Источник", style="bold", min_width=12)
    contrib_tbl.add_column(
        "Поднял выше K", justify="right", style="bold magenta", min_width=14
    )
    contrib_tbl.add_column("Согласен", justify="right", style="green", min_width=10)
    contrib_tbl.add_column("Ниже итога", justify="right", style="grey62", min_width=12)
    contrib_tbl.add_column("Нет данных", justify="right", style="grey39", min_width=12)
    contrib = stats.get("contribution", _init_contribution_stats())
    for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC"):
        is_disabled = src in (disabled_sources or set())
        c = contrib.get(src, {})
        raised = "—" if src == "Kaspersky" else str(c.get("raised_vs_kaspersky", 0))
        style = "dim" if is_disabled else None
        row_src = f"{src} (выкл)" if is_disabled else src
        contrib_tbl.add_row(
            row_src,
            raised,
            str(c.get("agreed", 0)),
            str(c.get("lowered", 0)),
            str(c.get("no_data", 0)),
            style=style,
        )

    exp_tbl = Table(
        title="[bold]Поиск эксплойтов[/bold]",
        box=box.SIMPLE_HEAVY,
        header_style="bold white on grey23",
        title_style="bold cyan",
        pad_edge=False,
    )
    exp_tbl.add_column("Источник", style="bold", min_width=22)
    exp_tbl.add_column("Проверено", justify="right", min_width=10)
    exp_tbl.add_column("Найдено", justify="right", style="bold red", min_width=10)
    exp_tbl.add_column("Ошибок", justify="right", style="yellow", min_width=10)
    exp_tbl.add_column("Статус", justify="left", min_width=10)
    for src_name, c in stats.get("exploit_sources", {}).items():
        st = (
            "[red]выключен[/red]"
            if src_name in (disabled_sources or set())
            else "[green]активен[/green]"
        )
        exp_tbl.add_row(
            src_name,
            str(c.get("checked", 0)),
            str(c.get("found", 0)),
            str(c.get("errors", 0)),
            st,
        )
    if not stats.get("exploit_sources"):
        exp_tbl.add_row("[dim]все выключены[/dim]", "—", "—", "—", "[red]off[/red]")
    found_total = stats.get("exploits_found_total", 0)
    exp_summary = Text.from_markup(
        f"[grey62]CVE с найденным эксплойтом:[/grey62] "
        f"[bold red]{found_total}[/bold red] / {processed}"
    )

    p1 = stats.get("priority_P1", 0)
    p2 = stats.get("priority_P2", 0)
    p3 = stats.get("priority_P3", 0)
    prio_line = Text.from_markup(
        f"[grey62]Приоритеты:[/grey62]  "
        f"[bold red]P1: {p1}[/bold red]  ·  "
        f"[bold dark_orange]P2: {p2}[/bold dark_orange]  ·  "
        f"[grey62]P3: {p3}[/grey62]"
    )

    cvss_vstats = stats.get("cvss_versions", {})
    v_3x = sum(
        v for k, v in cvss_vstats.items() if k.startswith("3") or k.startswith("4")
    )
    v_2x = sum(v for k, v in cvss_vstats.items() if k.startswith("2"))
    v_na = cvss_vstats.get("N/A", 0)
    cvss_line = Text.from_markup(
        f"[grey62]CVSS версия:[/grey62]  [green]3.x/4.0: {v_3x}[/green]  ·  "
        f"[yellow]2.0: {v_2x}[/yellow]  ·  "
        f"[grey39]нет CVSS: {v_na}[/grey39]"
    )

    extra_parts: List[str] = []
    if stats.get("cisa_kev", 0):
        extra_parts.append(f"[magenta]CISA KEV: {stats['cisa_kev']}[/magenta]")
    if stats.get("info", 0):
        extra_parts.append(f"[cyan]Info: {stats['info']}[/cyan]")
    if stats.get("errors", 0):
        extra_parts.append(f"[red]ошибок: {stats['errors']}[/red]")
    if stats.get("nvd_empty_200", 0):
        extra_parts.append(f"[yellow]NVD пустых 200: {stats['nvd_empty_200']}[/yellow]")
    if disabled_sources:
        extra_parts.append(
            f"[dim]выключены: {', '.join(sorted(disabled_sources))}[/dim]"
        )
    parts: List[Any] = [
        progress_panel,
        table,
        contrib_tbl,
        exp_tbl,
        exp_summary,
        prio_line,
        cvss_line,
    ]
    if extra_parts:
        parts.append(
            Panel(
                Text.from_markup("   ".join(extra_parts)),
                border_style="grey39",
                box=box.ROUNDED,
            )
        )
    return Group(*parts)


def print_final_report(
    stats: dict, top: List[Tuple[str, float, str]], config: Config
) -> None:
    _CONSOLE.print()
    if config.disabled_sources:
        _CONSOLE.print(
            Panel(
                Text.from_markup(
                    f"[yellow]Отключены в этом прогоне:[/yellow] "
                    f"[bold]{', '.join(sorted(config.disabled_sources))}[/bold]"
                ),
                border_style="yellow",
                box=box.ROUNDED,
            )
        )
    table = Table(
        title="[bold cyan]Итоговая статистика по источникам[/bold cyan]",
        box=box.ROUNDED,
        header_style="bold white on grey23",
    )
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
        table.add_row(
            row_src,
            *[str(c.get(s, 0)) for s in _SEV_ORDER],
            str(total_found),
            style=style,
        )
    _CONSOLE.print(table)

    contrib = stats.get("contribution", _init_contribution_stats())
    ct = Table(
        title="[bold]Вклад в итоговую оценку[/bold]",
        box=box.SIMPLE_HEAVY,
        header_style="bold white on grey23",
    )
    ct.add_column("Источник", style="bold")
    ct.add_column("Поднял выше K", justify="right", style="bold magenta")
    ct.add_column("Согласен", justify="right", style="green")
    ct.add_column("Ниже итога", justify="right", style="grey62")
    ct.add_column("Нет данных", justify="right", style="grey39")
    for src in ("Kaspersky", "NVD", "OSV", "CIRCL", "MSRC"):
        c = contrib.get(src, {})
        raised = "—" if src == "Kaspersky" else str(c.get("raised_vs_kaspersky", 0))
        is_off = src in config.disabled_sources
        style = "dim" if is_off else None
        row_src = f"{src} (выкл)" if is_off else src
        ct.add_row(
            row_src,
            raised,
            str(c.get("agreed", 0)),
            str(c.get("lowered", 0)),
            str(c.get("no_data", 0)),
            style=style,
        )
    _CONSOLE.print(ct)

    meta = Table.grid(padding=(0, 3))
    meta.add_column(style="grey62")
    meta.add_column(style="bold")
    meta.add_row("Ошибки сборки:", str(stats.get("errors", 0)))
    meta.add_row("Ошибки источников (CVE):", str(stats.get("source_errors", 0)))
    meta.add_row("Пропущено источниками (CVE):", str(stats.get("source_skipped", 0)))
    meta.add_row("Rate-limit:", str(stats.get("rate_limited", 0)))
    meta.add_row("NVD пустых 200:", str(stats.get("nvd_empty_200", 0)))
    meta.add_row("CISA KEV:", f"[magenta]{stats.get('cisa_kev', 0)}[/magenta]")
    meta.add_row("Эксплойты найдены:", str(stats.get("exploits_found_total", 0)))
    if stats.get("info", 0):
        meta.add_row("Info:", f"[cyan]{stats['info']}[/cyan]")
    meta.add_row("P1 (критич.):", f"[bold red]{stats.get('priority_P1', 0)}[/bold red]")
    meta.add_row(
        "P2 (важные):", f"[dark_orange]{stats.get('priority_P2', 0)}[/dark_orange]"
    )
    meta.add_row("P3 (прочие):", f"[grey62]{stats.get('priority_P3', 0)}[/grey62]")
    cvss_vstats = stats.get("cvss_versions", {})
    if cvss_vstats:
        v_3x = sum(
            v for k, v in cvss_vstats.items() if k.startswith("3") or k.startswith("4")
        )
        v_2x = sum(v for k, v in cvss_vstats.items() if k.startswith("2"))
        v_na = cvss_vstats.get("N/A", 0)
        meta.add_row("CVSS 3.x/4.0:", f"[green]{v_3x}[/green]")
        meta.add_row("CVSS 2.0:", f"[yellow]{v_2x}[/yellow]")
        meta.add_row("Без CVSS:", f"[grey39]{v_na}[/grey39]")
    _CONSOLE.print(
        Panel(
            meta, title="[bold]Метрики[/bold]", border_style="grey39", box=box.ROUNDED
        )
    )

    if top:
        tt = Table(
            title="[bold]ТОП-5 по CVSS score[/bold]",
            box=box.SIMPLE_HEAVY,
            header_style="bold white on grey23",
        )
        tt.add_column("#", style="grey62")
        tt.add_column("CVE", style="bold cyan")
        tt.add_column("Score", justify="right")
        tt.add_column("Критичность")
        for i, (cve, score, sev) in enumerate(top, 1):
            tt.add_row(str(i), cve, f"{score}", f"[{_sev_style(sev)}]{sev}[/]")
        _CONSOLE.print(tt)
