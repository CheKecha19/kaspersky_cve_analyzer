# traffic.py
from __future__ import annotations

import json
import os
import threading
import time
from collections import defaultdict
from email.utils import parsedate_to_datetime
from math import ceil
from urllib.parse import urlsplit, parse_qs

import requests
from rich.table import Table


def retry_delay(headers):
    """Parse both forms of Retry-After and a depleted GitHub quota."""
    value = headers.get("Retry-After")
    if value:
        try:
            return max(0, float(value))
        except ValueError:
            try:
                return max(0, parsedate_to_datetime(value).timestamp() - time.time())
            except (TypeError, ValueError, OverflowError):
                pass
    if headers.get("X-RateLimit-Remaining") == "0":
        try:
            return max(0, float(headers["X-RateLimit-Reset"]) - time.time() + 1)
        except (KeyError, ValueError):
            pass
    return 0


def source_name(url):
    endpoint = urlsplit(url)
    host = endpoint.hostname
    if host == "api.github.com":
        return "GitHub " + endpoint.path.split("/")[-1]
    if host == "vulners.com":
        return "Vulners " + endpoint.path.rstrip("/").split("/")[-1]
    if host == "msrc.microsoft.com":
        return "MSRC CSAF" if "/csaf/" in endpoint.path else "MSRC SUG"
    return {
        "services.nvd.nist.gov": "NVD",
        "api.osv.dev": "OSV",
        "vulnerability.circl.lu": "CIRCL",
        "cve.circl.lu": "CIRCL legacy",
        "api.msrc.microsoft.com": "MSRC SUG"
        if "/sug/" in endpoint.path
        else "MSRC CVRF",
        "catalog.update.microsoft.com": "MS Catalog",
        "www.cisa.gov": "CISA KEV",
        "raw.githubusercontent.com": "CISA KEV",
        "www.exploit-db.com": "ExploitDB",
        "packetstormsecurity.com": "PacketStorm",
        "0day.today": "0day.today",
    }.get(host, host or "other")


class WorkCancelled(Exception):
    """Stop a worker between bounded network operations."""


class Traffic:
    """Measure ordinary HTTP calls. No extra probe traffic is generated."""

    def __init__(self):
        self.lock = threading.Lock()
        self.until = defaultdict(float)
        self.reset()

    def reset(self):
        self.started = time.monotonic()
        self.samples = defaultdict(list)
        self.waited = defaultdict(float)
        self.hits = defaultdict(int)
        self.records = defaultdict(int)
        self.quotas = {}
        self.shapes = defaultdict(lambda: [0, 0, 0])
        self.last_http = {}
        self.auth_sent = {}

    def wait(self, name, interval, stop=None):
        start = time.monotonic()
        while True:
            if stop is not None and stop.is_set():
                raise WorkCancelled()
            with self.lock:
                now = time.monotonic()
                delay = self.until[name] - now
                if delay <= 0:
                    self.until[name] = now + interval
                    self.waited[name] += now - start
                    return
            if stop is not None:
                if stop.wait(delay):
                    raise WorkCancelled()
            else:
                time.sleep(delay)

    def observe(self, name, elapsed, response, batch_count=None, authenticated=None):
        with self.lock:
            status = response.status_code if response is not None else 0
            self.samples[name].append((elapsed, status))
            self.last_http[name] = status
            if authenticated is not None:
                self.auth_sent[name] = authenticated
            shape = self.shapes[name]
            shape[0 if batch_count is not None else 1] += 1
            shape[2] += batch_count or 0
            if response is None:
                return
            headers = response.headers
            quota = {
                k: headers[k]
                for k in (
                    "X-RateLimit-Limit",
                    "X-RateLimit-Remaining",
                    "X-RateLimit-Reset",
                    "RateLimit-Limit",
                    "RateLimit-Remaining",
                    "Retry-After",
                )
                if k in headers
            }
            if quota:
                self.quotas[name] = quota
            if name == "CIRCL":
                # If an auth header is sent but the server reports a lower
                # quota, respect the actual server limit right away.
                try:
                    limit = int(headers.get("X-RateLimit-Limit", "0"))
                    if limit > 0:
                        self.until[name] = max(self.until[name],
                                               time.monotonic() - elapsed + 60 / limit + .1)
                except (ValueError, TypeError):
                    pass
            depleted = headers.get("X-RateLimit-Remaining") == "0"
            delay = retry_delay(headers) if depleted or status >= 400 else 0
            if status == 429 and not delay:
                delay = 30
            if delay:
                bucket = "CIRCL" if name == "CIRCL legacy" else name
                self.until[bucket] = max(self.until[bucket], time.monotonic() + delay)

    def snapshot(self):
        duration = max(time.monotonic() - self.started, 0.000001)
        with self.lock:
            samples = {k: list(v) for k, v in self.samples.items()}
            hits = self.hits.copy()
            records = self.records.copy()
            waited = self.waited.copy()
            quotas = self.quotas.copy()
            shapes = {k: list(v) for k, v in self.shapes.items()}
            last_http = self.last_http.copy()
            auth_sent = self.auth_sent.copy()
        out = {}
        for name in sorted(set(samples) | set(hits) | set(records)):
            pairs = samples.get(name, [])
            lat = sorted(t for t, _ in pairs)
            n = len(lat)
            ok = sum(200 <= s < 300 for _, s in pairs)
            out[name] = dict(
                requests=n,
                batch_requests=shapes.get(name, [0, 0, 0])[0],
                single_requests=shapes.get(name, [0, 0, 0])[1],
                batch_ids_requested=shapes.get(name, [0, 0, 0])[2],
                last_http=last_http.get(name),
                auth_header_sent=auth_sent.get(name),
                http_2xx=ok,
                http_429=sum(s == 429 for _, s in pairs),
                http_404=sum(s == 404 for _, s in pairs),
                http_403=sum(s == 403 for _, s in pairs),
                network_errors=sum(s == 0 for _, s in pairs),
                avg_ms=round(sum(lat) * 1000 / n, 1) if n else None,
                p95_ms=round(lat[ceil(n * 0.95) - 1] * 1000, 1) if n else None,
                wait_sec=round(waited[name], 2),
                cache_hits=hits[name],
                http_status={
                    str(code): sum(s == code for _, s in pairs)
                    for code in sorted({s for _, s in pairs})
                },
                requests_per_sec=round(n / duration, 4),
                records=records.get(name),
                records_per_sec=round(records[name] / duration, 4)
                if name in records
                else None,
                headers=quotas.get(name, {}),
            )
        return {"elapsed_seconds": round(duration, 3), "sources": out}

    def report(self, console, path):
        data = self.snapshot()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        table = Table(
            "Источник",
            "HTTP",
            "Пакеты",
            "Одиноч.",
            "2xx",
            "429",
            "мс ср.",
            "p95 мс",
            "Кэш",
            "Зап./с",
            title="Запросы к источникам за текущий этап",
        )
        for name, row in data["sources"].items():
            table.add_row(
                name,
                *[
                    str(row[k]) if row[k] is not None else "—"
                    for k in (
                        "requests",
                        "batch_requests",
                        "single_requests",
                        "http_2xx",
                        "http_429",
                        "avg_ms",
                        "p95_ms",
                        "cache_hits",
                        "requests_per_sec",
                    )
                ],
            )
        console.print(table)
        console.print("Метрики:", str(path), markup=False)


traffic = Traffic()


def _batch_count(method, url, payload):
    """Count requests by endpoint and input shape without collecting CVE IDs."""
    name = source_name(url)
    parts = urlsplit(url)
    if name == "CIRCL" and method.upper() == "POST" and parts.path.rstrip("/").endswith("/bulk"):
        ids = (payload or {}).get("ids")
        return len(ids) if isinstance(ids, list) else 0
    if name == "NVD":
        ids = parse_qs(parts.query).get("cveIds")
        return len(ids[0].split(",")) if ids else None
    if name == "Vulners id":
        ids = (payload or {}).get("id")
        return len(ids) if isinstance(ids, list) else None
    return None


class MeasuredSession(requests.Session):
    def request(self, method, url, **kwargs):
        name = source_name(url)
        headers = dict(kwargs.get("headers") or {})
        if name.startswith("CIRCL"):
            contact = os.getenv("CVE_CONTACT", "").strip()
            headers["User-Agent"] = "CVE-Analyzer/18.1" + (
                f" ({contact})" if contact else ""
            )
            kwargs["headers"] = headers
        intervals = {
            "NVD": 0.65 if headers.get("apiKey") else 6.1,
            "GitHub code": 6.1,
            "GitHub repositories": 2.1,
            "CIRCL": 1.55 if headers.get("X-API-KEY") else 3.1,
            "CIRCL legacy": 3.1,
            "Vulners id": 0.55,
        }
        bucket = "CIRCL" if name == "CIRCL legacy" else name
        interval = intervals.get(name, getattr(self, "source_interval", 0))
        if name == "CIRCL":
            with traffic.lock:
                try:
                    limit = int(traffic.quotas.get(name, {}).get("X-RateLimit-Limit", 0))
                    if limit > 0:
                        interval = max(interval, 60 / limit + .1)
                except (ValueError, TypeError):
                    pass
        batch_count = _batch_count(method, url, kwargs.get("json"))
        authenticated = any(k.lower() in {"x-api-key", "apikey", "authorization"}
                            and bool(v) for k, v in headers.items())
        traffic.wait(bucket, interval,
                     getattr(self, "stop_event", None))
        start = time.monotonic()
        response = None
        try:
            if any(k.lower() in {"x-api-key", "apikey"} for k in headers):
                kwargs["allow_redirects"] = False
            response = super().request(method, url, **kwargs)
            return response
        finally:
            self.last_status = response.status_code if response is not None else 0
            self.last_quota_limited = bool(response is not None and (
                response.status_code == 429 or (
                    response.status_code == 403 and (
                        response.headers.get("X-RateLimit-Remaining") == "0"
                        or response.headers.get("Retry-After")
                    )
                )
            ))
            traffic.observe(name, time.monotonic() - start, response, batch_count, authenticated)
