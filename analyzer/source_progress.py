# source_progress.py
"""Console counters for unique IDs, separate from HTTP request counters."""
from dataclasses import dataclass, field
import time

from rich.console import Group
from rich.table import Table
from rich.text import Text
from .traffic import traffic


def duration(seconds):
    if seconds is None:
        return "—"
    seconds = max(0, int(seconds))
    return f"{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"


@dataclass
class Counter:
    total: int
    restored: int = 0
    data: int = 0
    restored_data: int = 0
    restored_skipped: int = 0
    empty: int = 0
    error: int = 0
    skipped: int = 0
    started: float = field(default_factory=time.monotonic)
    finished: float | None = None

    @property
    def done(self):
        return self.data + self.empty + self.error + self.skipped

    def add(self, status, restored=False):
        setattr(self, status, getattr(self, status) + 1)
        if restored:
            self.restored += 1
            self.restored_data += status == "data"
            self.restored_skipped += status == "skipped"

    def metrics(self):
        elapsed = max(.001, (self.finished or time.monotonic()) - self.started)
        count = self.done - self.restored - self.skipped + self.restored_skipped
        speed = count / elapsed * 60
        return speed, (self.total - self.done) / (speed / 60) if speed else None

    def data_rate(self):
        elapsed = max(.001, (self.finished or time.monotonic()) - self.started)
        return (self.data - self.restored_data) / elapsed * 60


def render(counters, profile, total, ready, enriched, start, snapshot):
    table = Table(title="Независимые очереди источников · уникальные CVE",
                  expand=True, header_style="bold cyan")
    for title in ("Источник", "Прогресс", "Данные", "Пусто", "Ошиб.", "Проп.",
                  "HTTP П/О", "Квота/мин", "CVE/мин", "Данн./мин", "ETA"):
        table.add_column(title, no_wrap=True, justify="left" if title == "Источник" else "right")
    http = traffic.snapshot()["sources"]
    for name, count in counters.items():
        keys = {
            "CIRCL": ["CIRCL", "CIRCL legacy"], "Vulners ID": ["Vulners id"],
            "MSRC": ["MSRC CSAF", "MSRC CVRF", "MSRC SUG", "MS Catalog"],
            "github.com (repos)": ["GitHub repositories"],
            "nuclei-templates": ["GitHub code"], "metasploit": ["GitHub code"],
            "vulners.com": ["Vulners lucene"], "exploit-db.com": ["ExploitDB"],
            "packetstormsecurity.com": ["PacketStorm"],
        }.get(name, [name])
        measured = [http[k] for k in keys if k in http]
        batch_calls = sum(item.get("batch_requests", 0) for item in measured)
        singles = sum(item.get("single_requests", 0) for item in measured)
        limit = http.get("CIRCL", {}).get("headers", {}).get("X-RateLimit-Limit") if name == "CIRCL" else None
        quota = str(limit) if limit else "—"
        if limit and http["CIRCL"].get("auth_header_sent") and limit == "20":
            quota += " (!)"
        request_text = f"{batch_calls}/{singles}" if measured else "0/0"
        if name in ("nuclei-templates", "metasploit"):
            request_text += "*"
        speed, eta = count.metrics()
        pct = count.done * 100 / count.total if count.total else 100
        state = "green" if count.done == count.total else "cyan"
        if count.error or count.skipped:
            state = "yellow"
        progress = f"{count.done}/{count.total} {pct:.0f}%"
        if count.total and count.skipped == count.total:
            progress = "отключён"
        elif not count.total:
            progress = "не применимо"
        table.add_row(name, Text(progress, style=state),
                      str(count.data), str(count.empty), str(count.error), str(count.skipped),
                      request_text, quota,
                      f"{speed:.1f}", f"{count.data_rate():.1f}", duration(0 if count.done == count.total else eta))
    return Group(
        Text(f"Режим {profile.upper()}   Время {duration(time.monotonic()-start)}", style="bold"),
        Text(f"Сводная: CVE с данными {enriched}/{total} | Все очереди дали статус {ready}/{total}"),
        Text(f"Снимок Excel: {snapshot} | HTTP П/О: пакетные / одиночные; * общий GitHub Code", style="dim"), table
    )
