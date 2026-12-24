# batches.py
from __future__ import annotations

from dataclasses import dataclass, field

from .config import VULNERS_402, VULNERS_SEARCH_ID_API, api_log, exp_log
from .http import http_get, http_post
from .nvd import NvdResult, parse_nvd_payload
from .traffic import traffic
from .vulners import parse_vulners


@dataclass
class MetadataBatch:
    """Bound memory to a single group of requested IDs."""

    nvd: dict = field(default_factory=dict)
    vulners: dict = field(default_factory=dict)
    circl: dict = field(default_factory=dict)
    vulners_errors: set = field(default_factory=set)
    circl_errors: set = field(default_factory=set)
    circl_blocked: bool = False

    def fetch(self, ids, ctx):
        config = ctx.config
        self.nvd.clear()
        self.vulners.clear()
        self.vulners_errors.clear()
        self.circl.clear()
        self.circl_errors.clear()
        self.circl_blocked = False
        missing = []
        for key in ids:
            if "NVD" in config.disabled_sources:
                self.nvd[key] = NvdResult()
                continue
            cached = ctx.nvd_cache.get(key)
            if cached and cached.get("has_data"):
                traffic.hits["NVD"] += 1
                self.nvd[key] = NvdResult(**cached)
            else:
                missing.append(key)
        if missing:
            self._nvd(missing, ctx)
        if config.flags.circl and "CIRCL" not in config.disabled_sources:
            uncached = [cid for cid in ids if ctx.circl_cache.get(cid) is None]
            if len(uncached) > 1:
                self._circl(uncached, ctx)
        if config.secrets.vulners_api_key and "Vulners" not in config.disabled_sources:
            self._vulners(ids, ctx)

    def _circl(self, ids, ctx):
        """Read a bulk response. Fast mode never fans out to legacy GETs."""
        if not ids:
            return
        cfg = ctx.config
        fast = cfg.profile == "fast"
        key = cfg.secrets.circl_api_key
        resp = http_post(
            ctx.session,
            "https://vulnerability.circl.lu/api/vulnerability/bulk",
            headers={"X-API-KEY": key} if key else None,
            json_body={"ids": ids},
            timeout=cfg.http.timeout, policy=cfg.http, retries=2,
        )
        status = resp.status_code if resp is not None else 0
        if status != 200:
            if fast and status == 413 and len(ids) > 1:
                mid = len(ids) // 2
                self._circl(ids[:mid], ctx)
                if self.circl_blocked:
                    self.circl_errors.update(ids[mid:])
                else:
                    self._circl(ids[mid:], ctx)
                return
            self.circl_errors.update(ids)
            if status in (401, 403) and not getattr(ctx.session, "last_quota_limited", False):
                self.circl_blocked = True
            api_log.warning("CIRCL bulk HTTP %d: %d CVE; %s", status, len(ids),
                            "без одиночных GET" if fast else "возможен GET")
            return
        requested = set(ids)
        omitted = []
        seen = set()
        try:
            entries = resp.json()["data"]
            if not isinstance(entries, list):
                raise TypeError("data must be list")
            for entry in entries:
                cid = entry["id"].upper()
                if cid not in requested or cid in seen:
                    continue
                seen.add(cid)
                payload = entry["vulnerability"]
                if entry.get("omitted"):
                    if entry["omitted"] == "size_limit":
                        omitted.append(cid)
                    else:
                        self.circl_errors.add(cid)
                elif payload is None or isinstance(payload, dict):
                    self.circl[cid] = payload
                    if payload:
                        traffic.records["CIRCL"] += 1
                else:
                    self.circl_errors.add(cid)
            # Missing entries violate the documented response shape. A real null
            # entry, in contrast, is an explicit "not found".
            self.circl_errors.update(requested - seen)
        except (TypeError, KeyError, AttributeError, ValueError):
            self.circl_errors.update(requested - self.circl.keys())
            api_log.warning("Некорректный ответ CIRCL bulk")
            return
        if not omitted:
            return
        if not fast:
            self.circl_errors.update(omitted)
            return
        # The provider documents a 16 MiB response budget. Rebatch only the
        # omitted IDs. Split if every entry was omitted; never loop on one ID.
        if len(ids) == 1:
            self.circl_errors.update(omitted)
            return
        if len(omitted) == len(ids):
            mid = len(omitted) // 2
            groups = [omitted[:mid], omitted[mid:]]
        else:
            groups = [omitted]
        for group in groups:
            if self.circl_blocked:
                self.circl_errors.update(group)
            else:
                self._circl(group, ctx)

    def _nvd(self, ids, ctx):
        cfg = ctx.config
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=" + ",".join(ids)
        key = cfg.secrets.nvd_api_key
        resp = http_get(
            ctx.session,
            url,
            timeout=cfg.http.timeout,
            headers={"apiKey": key} if key else None,
            retries=cfg.http.max_attempts,
            policy=cfg.http,
        )
        status = resp.status_code if resp is not None else 0
        if status in ((413, 414) if cfg.profile == "fast" else (400, 404, 413, 414, 422)) and len(ids) > 1:
            mid = len(ids) // 2
            self._nvd(ids[:mid], ctx)
            self._nvd(ids[mid:], ctx)
            return
        if status != 200:
            reason = {0: "network", 403: "403", 429: "429"}.get(status, "http")
            api_log.warning("NVD HTTP %d, CVE: %d", status, len(ids))
            for cid in ids:
                self.nvd[cid] = (
                    NvdResult() if status == 404 and (len(ids) == 1 or cfg.profile != "fast") else NvdResult(error=reason)
                )
            return
        try:
            items = resp.json()["vulnerabilities"]
            if not isinstance(items, list):
                raise TypeError
            by_id = {i["cve"]["id"].upper(): i for i in items}
        except (AttributeError, TypeError, KeyError, ValueError):
            api_log.warning("NVD: некорректный JSON или схема")
            self.nvd.update({i: NvdResult(error="parse") for i in ids})
            return
        absent = []
        for cid in ids:
            if cid not in by_id:
                absent.append(cid)
                continue
            try:
                value = parse_nvd_payload({"vulnerabilities": [by_id[cid]]})
            except (ValueError, TypeError, AttributeError, KeyError):
                self.nvd[cid] = NvdResult(error="parse")
                continue
            value.empty_200 = not value.has_data
            self.nvd[cid] = value
            traffic.records["NVD"] += 1
            if value.has_data:
                ctx.nvd_cache.set(cid, value.__dict__)
        if absent and len(ids) > 1 and cfg.profile != "fast":
            for cid in absent:
                self._nvd([cid], ctx)
        else:
            self.nvd.update({cid: NvdResult(empty_200=True) for cid in absent})

    def _vulners(self, ids, ctx):
        cfg = ctx.config
        if "Vulners" in cfg.disabled_sources:
            self.vulners_errors.update(ids)
            return
        response = http_post(
            ctx.session,
            VULNERS_SEARCH_ID_API,
            headers={"X-Api-Key": cfg.secrets.vulners_api_key},
            json_body={"id": ids if cfg.profile == "fast" or len(ids) > 1 else ids[0], "references": True},
            timeout=cfg.http.timeout,
            retries=2,
            policy=cfg.http,
        )
        if response is None:
            self.vulners_errors.update(ids)
            return
        if response.status_code == 402:
            exp_log.warning(
                "Vulners ID: %s. Источник отключён до конца запуска.", VULNERS_402
            )
            cfg.disabled_sources.add("Vulners")
            self.vulners_errors.update(ids)
            return
        if response.status_code in ((413,) if cfg.profile == "fast" else (400, 413, 422)) and len(ids) > 1:
            mid = len(ids) // 2
            self._vulners(ids[:mid], ctx)
            self._vulners(ids[mid:], ctx)
            return
        if response.status_code in (401, 403) and not getattr(ctx.session, "last_quota_limited", False):
            cfg.disabled_sources.add("Vulners")
        if response.status_code not in (200, 206):
            exp_log.warning("Vulners ID HTTP %d", response.status_code)
            self.vulners_errors.update(ids)
            return
        try:
            raw = response.json()
            if raw.get("result", "OK") != "OK":
                exp_log.warning("Vulners ID: ответ с ошибкой")
                self.vulners_errors.update(ids)
                return
            records = raw.get("data", raw)
            docs = records.get("documents") or records
            for cid in ids:
                if cid in docs:
                    self.vulners[cid] = parse_vulners(cid, {"data": records})
                    traffic.records["Vulners id"] += 1
                elif len(ids) > 1 and cfg.profile != "fast":
                    self._vulners([cid], ctx)
                elif response.status_code == 206:
                    self.vulners_errors.add(cid)
        except (ValueError, AttributeError, KeyError, TypeError):
            exp_log.warning("Vulners ID: некорректный ответ")
            self.vulners_errors.update(i for i in ids if i not in self.vulners)
