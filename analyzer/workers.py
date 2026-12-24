# workers.py
"""Independent source queues with bounded timeouts and shared quota buckets."""
from __future__ import annotations

import threading
from dataclasses import dataclass
from types import SimpleNamespace

from .batches import MetadataBatch
from .circl import CirclResult, _circl_extract_all, circl_lookup
from .config import Config, log
from .http import create_session
from .indicators import _check_one_source, build_exploit_sources
from .kev import load_cisa_kev
from .msrc import MsrcResult, msrc_lookup
from .nvd import NvdResult
from .osv import OsvResult, osv_lookup
from .traffic import WorkCancelled, traffic


@dataclass
class Job:
    name: str
    ids: list[str]
    kind: str
    enabled: bool = True
    source: object = None
    interval: float = 0


RESULT_TYPES = {
    "NVD": NvdResult, "CIRCL": CirclResult, "OSV": OsvResult, "MSRC": MsrcResult
}


def make_jobs(config: Config, index: dict) -> list[Job]:
    ids = sorted(index)
    unavailable = config.disabled_sources
    jobs = [
        Job("NVD", ids, "nvd", "NVD" not in unavailable),
    ]
    if config.flags.cisa:
        jobs.append(Job("CISA KEV", ids, "cisa", "CISA" not in unavailable))
    if config.flags.circl:
        jobs.append(Job("CIRCL", ids, "circl", "CIRCL" not in unavailable))
    jobs.append(Job("Vulners ID", ids, "vulners",
                    bool(config.secrets.vulners_api_key) and "Vulners" not in unavailable))
    if config.flags.osv:
        jobs.append(Job("OSV", ids, "osv", "OSV" not in unavailable, interval=.25))
    if config.profile == "full":
        microsoft = [cid for cid in ids if index[cid].get("is_microsoft")]
        jobs.append(Job("MSRC", microsoft, "msrc", "MSRC" not in unavailable))
    if config.flags.exploit_check:
        # Keep each existing search independent. GitHub code workers share one
        # limiter in MeasuredSession. No increase to the provider quota.
        active = {src.name: src for src in build_exploit_sources(config)}
        names = ["exploit-db.com", "packetstormsecurity.com", "github.com (repos)",
                 "nuclei-templates", "metasploit", "vulners.com"]
        if config.flags.enable_0day:
            names.append("0day.today")
        for name in names:
            src = active.get(name)
            jobs.append(Job(name, ids, "additional", enabled=src is not None,
                            source=src, interval=.8))
    return jobs


def _batches(ids, size):
    for i in range(0, len(ids), size):
        yield ids[i:i + size]


def _status(value, session):
    if isinstance(value, NvdResult):
        if value.error:
            return "error"
        return "data" if value.has_data or value.published != "N/A" else "empty"
    if isinstance(value, MsrcResult):
        found = value != MsrcResult()
    else:
        found = bool(
            getattr(value, "has_data", False)
            or getattr(value, "published", "N/A") not in ("N/A", "", None)
            or getattr(value, "epss", None) is not None
            or getattr(value, "patch_urls", ())
            or getattr(value, "workaround", False)
            or getattr(value, "package", "N/A") not in ("N/A", "", None)
        )
    if found:
        return "data"
    last = getattr(session, "last_status", None)
    return "error" if last is not None and last not in (200, 206, 404) else "empty"


def produce(job, ids, ctx, session, stop):
    """Yield exactly one terminal result per CVE unless cancelled."""
    config = ctx.config
    local = SimpleNamespace(
        config=config, session=session, nvd_cache=ctx.nvd_cache,
        circl_cache=ctx.circl_cache
    )
    if not job.enabled:
        for cid in ids:
            yield cid, "skipped", None
        return
    if job.kind == "cisa":
        index = load_cisa_kev(session, config)
        for cid in ids:
            value = index.get(cid)
            yield cid, ("data" if value else "empty") if index else "error", value
        return
    if job.kind in ("nvd", "circl", "vulners"):
        circl_blocked = False
        for group in _batches(ids, config.batch_size):
            if stop.is_set():
                return
            batch = MetadataBatch()
            if job.kind == "nvd":
                missing = []
                for cid in group:
                    cached = ctx.nvd_cache.get(cid)
                    if cached and cached.get("has_data"):
                        traffic.hits["NVD"] += 1
                        batch.nvd[cid] = NvdResult(**cached)
                    else:
                        missing.append(cid)
                if missing:
                    batch._nvd(missing, local)
                for cid in group:
                    val = batch.nvd.get(cid)
                    yield cid, _status(val, session) if val else "error", val
            elif job.kind == "circl":
                if config.profile == "fast":
                    cached = {cid: ctx.circl_cache.get(cid) for cid in group}
                    missing = [cid for cid, val in cached.items() if val is None]
                    if missing and not circl_blocked:
                        batch._circl(missing, local)
                        circl_blocked = batch.circl_blocked
                    for cid in group:
                        if stop.is_set():
                            return
                        session.last_status = None
                        if cached[cid] is not None:
                            traffic.hits["CIRCL"] += 1
                            value = CirclResult(**cached[cid])
                            yield cid, _status(value, session), value
                        elif cid in batch.circl:
                            raw = batch.circl[cid]
                            value = _circl_extract_all(raw) if raw else CirclResult()
                            status = _status(value, session)
                            if value.has_data:
                                ctx.circl_cache.set(cid, value.__dict__)
                            yield cid, status, value
                        else:
                            # Omitted, malformed, or failed bulk result: unknown.
                            # No per-CVE calls, even if CVSS is absent.
                            yield cid, "error" if cid in batch.circl_errors else "skipped" if circl_blocked else "error", None
                else:
                    missing = [cid for cid in group if ctx.circl_cache.get(cid) is None]
                    if len(missing) > 1:
                        batch._circl(missing, local)
                    for cid in group:
                        if stop.is_set():
                            return
                        session.last_status = None
                        value = circl_lookup(cid, session, config, ctx.circl_cache, batch.circl)
                        yield cid, _status(value, session), value
            else:
                if "Vulners" in config.disabled_sources:
                    for cid in group:
                        yield cid, "skipped", None
                    continue
                batch._vulners(group, local)
                for cid in group:
                    value = batch.vulners.get(cid)
                    status = "error" if cid in batch.vulners_errors else (
                        "data" if value is not None else "empty"
                    )
                    yield cid, status, value
        return

    for cid in ids:
        if stop.is_set():
            return
        session.last_status = None
        try:
            if job.kind == "osv":
                value = osv_lookup(cid, session, config, ctx.osv_cache)
            elif job.kind == "msrc":
                value = msrc_lookup(cid, session, config, ctx.msrc_cache)
            else:
                if not ctx.source_health.is_enabled(job.name) or (
                    job.name == "vulners.com" and "Vulners" in config.disabled_sources
                ):
                    yield cid, "skipped", None
                    continue
                urls, error = _check_one_source(job.source, cid, session, config)
                if error and (error == "http_429" or getattr(session, "last_quota_limited", False)) and not stop.is_set():
                    urls, error = _check_one_source(job.source, cid, session, config)
                if error:
                    if job.name == "vulners.com" and error == "http_402":
                        ctx.source_health.failure(job.name)
                        ctx.source_health.failure(job.name)
                    # A quota response is handled by the shared limiter.
                    if error != "http_429" and not getattr(session, "last_quota_limited", False):
                        ctx.source_health.failure(job.name)
                    yield cid, "error", None
                else:
                    ctx.source_health.success(job.name)
                    yield cid, "data" if urls else "empty", urls[:3]
                continue
            yield cid, _status(value, session), value
        except WorkCancelled:
            return
        except Exception:
            log.exception("Ошибка источника %s, %s", job.name, cid)
            yield cid, "error", None


def worker(job, ids, ctx, queue, stop: threading.Event):
    session = None
    sent = set()
    try:
        session = create_session(insecure=ctx.config.insecure)
        session.stop_event = stop
        session.source_interval = job.interval
        for cid, status, value in produce(job, ids, ctx, session, stop):
            if stop.is_set():
                break
            queue.put((job.name, cid, status, value))
            sent.add(cid)
    except WorkCancelled:
        pass
    except Exception:
        log.exception("Очередь %s остановилась", job.name)
    finally:
        if session is not None:
            session.close()
        if not stop.is_set():
            for cid in ids:
                if cid not in sent:
                    queue.put((job.name, cid, "error", None))
        queue.put((job.name, None, "done", None))
