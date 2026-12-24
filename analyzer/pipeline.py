# pipeline.py
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, is_dataclass
from queue import Empty, SimpleQueue
import threading
from pathlib import Path
from typing import Dict, List, Tuple

from rich.live import Live

from .analysis import RunContext
from .aggregate import assemble, restore
from .source_progress import Counter, render
from .workers import make_jobs, worker
from .batches import MetadataBatch
from .cache import SqliteCache
from .config import (
    CIRCL_CACHE_DB,
    MSRC_CACHE_DB,
    NVD_CACHE_DB,
    OSV_CACHE_DB,
    PROGRESS_DB,
    Config,
    log,
)
from .dashboard import _CONSOLE
from .detail import Col, ExcelWriter, apply_color_formatting, write_app_hosts_sheet
from .files import backup_report, output_paths
from .http import SourceHealth, create_session
from .indicators import build_exploit_sources
from .inputs import (
    _build_cve_index,
    _collect_app_hosts,
    collect_input_files,
    load_merged_dataframe,
)
from .statistics import _update_stats
from .summary import write_summary


class PipelineRunner:
    def __init__(self, config, ctx, writer, output_file, cve_index, cve_list, app_to_hosts):
        self.config, self.ctx = config, ctx
        self.writer, self.output_file = writer, output_file
        self.index, self.ids, self.app_to_hosts = cve_index, cve_list, app_to_hosts
        self.jobs = make_jobs(config, cve_index)
        self.additional = {j.name for j in self.jobs if j.kind == "additional"}
        self.expected = {cid: set() for cid in self.ids}
        for job in self.jobs:
            for cid in job.ids:
                self.expected[cid].add(job.name)
        self.received = {cid: {} for cid in self.ids}
        self.counters = {j.name: Counter(len(j.ids)) for j in self.jobs}
        self.results = {}
        self.ready = set()
        self.enriched = set()
        self.signature = hashlib.sha256(json.dumps([
            str(Path(config.input_file).resolve()), output_file, config.summary_file,
            config.mode, config.profile, vars(config.flags), cve_index,
            [(j.name, j.enabled) for j in self.jobs],
            [bool(v) for v in vars(config.secrets).values()]
        ], default=sorted, ensure_ascii=False, sort_keys=True).encode()).hexdigest()

    def _record(self, name, cid, status, value, restored=False):
        if name in self.received[cid]:
            return
        self.received[cid][name] = (status, value)
        self.counters[name].add(status, restored)
        if status == "data":
            self.enriched.add(cid)
        if self.expected[cid] <= self.received[cid].keys():
            self.ready.add(cid)
        if not restored and status in ("data", "empty"):
            payload = asdict(value) if is_dataclass(value) else value
            self.ctx.progress_db.set(name + "|" + cid, {"status": status, "value": payload})
        self.results[cid] = assemble(
            cid, self.index[cid], self.config, self.expected[cid],
            self.received[cid], self.additional
        )

    def _restore(self):
        db = self.ctx.progress_db
        saved = db.get("progress") if self.config.resume else None
        if not saved or saved.get("signature") != self.signature:
            db.clear()
            db.set("progress", {"signature": self.signature})
            db.flush()
            return
        for job in self.jobs:
            for cid in job.ids:
                saved = db.get(job.name + "|" + cid)
                if job.enabled and saved and saved.get("status") in ("data", "empty"):
                    self._record(job.name, cid, saved["status"],
                                 restore(job.name, saved["value"]), restored=True)

    def _all_results(self):
        return [self.results[cid] if cid in self.results else assemble(
            cid, self.index[cid], self.config, self.expected[cid], {}, self.additional
        ) for cid in self.ids]

    def _snapshot(self):
        write_summary(self.config.summary_file, [r.summary for r in self._all_results()])

    def run(self):
        self._restore()
        stop = threading.Event()
        queue = SimpleQueue()
        threads = []
        start = time.monotonic()
        last_save = start
        last_flush = start
        snapshot = "ожидание"
        interrupted = False
        remaining = set()
        for job in self.jobs:
            ids = [cid for cid in job.ids if job.name not in self.received[cid]]
            if not ids:
                self.counters[job.name].finished = start
                continue
            remaining.add(job.name)
            thread = threading.Thread(target=worker, args=(job, ids, self.ctx, queue, stop),
                                      name=job.name)
            threads.append(thread)
            thread.start()
        def display():
            return render(self.counters, self.config.profile, len(self.ids), len(self.ready),
                          len(self.enriched), start, snapshot)
        try:
            with Live(display(), console=_CONSOLE, refresh_per_second=2, transient=False) as live:
                last_render = 0
                while remaining:
                    try:
                        name, cid, status, value = queue.get(timeout=.25)
                    except Empty:
                        pass
                    else:
                        if cid is None:
                            remaining.discard(name)
                            self.counters[name].finished = time.monotonic()
                        else:
                            self._record(name, cid, status, value)
                    now = time.monotonic()
                    if now-last_flush >= 5:
                        self.ctx.progress_db.flush()
                        last_flush = now
                    if self.config.snapshot_seconds and now-last_save >= self.config.snapshot_seconds:
                        try:
                            self._snapshot()
                            snapshot = time.strftime("%H:%M:%S")
                        except PermissionError:
                            snapshot = "файл открыт в Excel, повторим позже"
                        last_save = now
                    if now-last_render >= .5:
                        live.update(display())
                        last_render = now
                live.update(display())
        except KeyboardInterrupt:
            interrupted = True
            _CONSOLE.print("[yellow]Остановлено. Сохраняю полученные данные.[/yellow]")
        finally:
            stop.set()
            for thread in threads:
                thread.join()
            while True:
                try:
                    name, cid, status, value = queue.get_nowait()
                except Empty:
                    break
                if cid is not None:
                    self._record(name, cid, status, value)
                else:
                    self.counters[name].finished = time.monotonic()
            self.ctx.progress_db.flush()
        stats = {"errors": 0, "interrupted": interrupted, "critical": 0, "high": 0,
                 "medium": 0, "low": 0, "info": 0, "not_found": 0, "rate_limited": 0}
        stats["source_progress"] = {name: {
            "total": c.total, "checked": c.done-c.skipped, "done": c.done, "data": c.data,
            "empty": c.empty, "errors": c.error, "skipped": c.skipped,
            "restored": c.restored, "cve_per_min": round(c.metrics()[0], 2),
            "data_per_min": round(c.data_rate(), 2),
        } for name, c in self.counters.items()}
        stats["source_errors"] = sum(c.error for c in self.counters.values())
        stats["source_skipped"] = sum(c.skipped for c in self.counters.values())
        top = []
        results = self._all_results()
        for cid, result in zip(self.ids, results):
            self.writer.append(result.row)
            _update_stats(stats, result)
            score = result.row[Col.CVSS_SCORE]
            if isinstance(score, (float, int)):
                top.append((cid, float(score), result.combined_severity))
        self.writer.close()
        write_summary(self.config.summary_file, [r.summary for r in results])
        apply_color_formatting(self.output_file)
        write_app_hosts_sheet(self.output_file, self.app_to_hosts)
        _CONSOLE.print("Полный отчёт:", self.output_file, markup=False)
        _CONSOLE.print("Краткий отчёт:", self.config.summary_file, markup=False)
        _CONSOLE.print(render(self.counters, self.config.profile, len(self.ids), len(self.ready),
                              len(self.enriched), start, "итог сохранён"))
        if any(c.error or c.skipped for c in self.counters.values()):
            _CONSOLE.print("[yellow]Некоторые источники не вернули данные. См. колонки Ошиб./Проп. и комментарии.[/yellow]")
        return stats, sorted(top, key=lambda x: x[1], reverse=True)[:5]


def run_pipeline(config: Config) -> Tuple[dict, List[Tuple[str, float, str]]]:
    config.apply_profile()
    log.info(
        "Старт: input=%s, mode=%s, disabled=%s",
        config.input_file,
        config.mode,
        sorted(config.disabled_sources),
    )

    # Рекурсивный сбор .xls/.xlsx/.xlsm и склейка в памяти
    full, short = output_paths(
        config.input_file, config.mode, config.output_file, config.summary_file
    )
    config.output_file, config.summary_file = str(full), str(short)
    files = collect_input_files(config.input_file, {full, short})
    if not files:
        _CONSOLE.print(
            f"[red]Под '{config.input_file}' не найдено ни одного .xls/.xlsx[/red]"
        )
        return {}, []
    log.info("Найдено входных файлов: %d", len(files))
    for f in files:
        log.info("  • %s", f)

    try:
        df = load_merged_dataframe(files)
    except SystemExit as e:
        _CONSOLE.print(f"[red]{e}[/red]")
        return {}, []

    cve_col = "CVE"
    vendor_col = "Vendor" if "Vendor" in df else None
    device_col = "Device" if "Device" in df else None
    app_col = "Application" if "Application" in df else None
    sev_col = "Severity" if "Severity" in df else None
    if vendor_col and config.mode != "all":
        before = len(df)
        is_ms_mask = df[vendor_col].str.contains(
            "microsoft", case=False, na=False, regex=False
        )
        if config.mode == "third-party":
            df = df[~is_ms_mask]
        elif config.mode == "microsoft":
            df = df[is_ms_mask]
        log.info("Фильтр '%s': %d → %d", config.mode, before, len(df))

    app_to_hosts = _collect_app_hosts(df, app_col, device_col)
    cve_index = _build_cve_index(df, cve_col, vendor_col, device_col, app_col, sev_col)
    cve_list = sorted(cve_index.keys())
    ms_count = sum(1 for v in cve_index.values() if v.get("is_microsoft"))
    log.info("Уникальных CVE: %d, из них Microsoft: %d", len(cve_list), ms_count)

    output_file = config.output_file
    out_dir = os.path.dirname(os.path.abspath(output_file))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    session = create_session(insecure=config.insecure)
    nvd_cache = SqliteCache(NVD_CACHE_DB, config.cache.ttl)
    osv_cache = SqliteCache(OSV_CACHE_DB, config.cache.ttl)
    circl_cache = SqliteCache(CIRCL_CACHE_DB, config.cache.ttl)
    msrc_cache = SqliteCache(MSRC_CACHE_DB, config.cache.ttl)
    progress_db = SqliteCache(PROGRESS_DB, ttl=365 * 24 * 3600)
    try:
        cisa_kev = {}
        exploit_sources = build_exploit_sources(config)
        health = SourceHealth(config.source_failure_threshold)
        for report in (full, short):
            backup_report(report)
        writer = ExcelWriter(output_file, flush_interval_sec=config.flush_interval_sec)
        ctx = RunContext(
            config=config,
            session=session,
            nvd_cache=nvd_cache,
            osv_cache=osv_cache,
            circl_cache=circl_cache,
            msrc_cache=msrc_cache,
            progress_db=progress_db,
            exploit_sources=exploit_sources,
            source_health=health,
            batch=MetadataBatch(),
            cisa_kev=cisa_kev,
        )
        runner = PipelineRunner(
            config, ctx, writer, output_file, cve_index, cve_list, app_to_hosts
        )
        return runner.run()
    finally:
        for cache in (nvd_cache, osv_cache, circl_cache, msrc_cache):
            cache.evict_expired()
            cache.close()
        progress_db.close()
        session.close()
