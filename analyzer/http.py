# http.py
from __future__ import annotations

import logging
import random
import re
import threading
import time
from typing import Dict, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .config import HttpPolicy, api_log, exp_log
from .traffic import MeasuredSession, WorkCancelled, retry_delay

_REDACT_RE = re.compile(
    r"(api[_-]?key|token|secret|password|apikey)=([^&\s]+)",
    re.IGNORECASE,
)


def _redact_url(url: str) -> str:
    return _REDACT_RE.sub(r"\1=***", url)


def create_session(*, insecure: bool = False) -> requests.Session:
    session = MeasuredSession()
    session.headers.update(
        {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept": (
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        }
    )
    retry = Retry(
        total=0,
        connect=0,
        read=0,
        status=0,
        redirect=5,
        respect_retry_after_header=False,
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=8, pool_maxsize=8)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.verify = not insecure
    return session


def http_request(
    method: str,
    session: requests.Session,
    url: str,
    *,
    timeout: Tuple[float, float],
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[dict] = None,
    retries: int = 1,
    policy: Optional[HttpPolicy] = None,
    logger: logging.Logger = api_log,
) -> Optional[requests.Response]:
    def pause(seconds):
        stop = getattr(session, "stop_event", None)
        if isinstance(stop, threading.Event):
            if stop.wait(seconds):
                raise WorkCancelled()
        else:
            time.sleep(seconds)

    policy = policy or HttpPolicy()
    last_exc: Optional[Exception] = None
    for attempt in range(1, retries + 1):
        try:
            resp = session.request(
                method, url, headers=headers, json=json_body, timeout=timeout
            )
            status = resp.status_code
            if status in (429, 500, 502, 503, 504) and attempt < retries:
                base = min(policy.backoff_base**attempt, policy.backoff_max)
                base = max(base, retry_delay(resp.headers))
                sleep_t = base + random.uniform(0, 0.6)
                logger.warning(
                    "%s: %s, %d/%d, %.1fs",
                    _redact_url(url),
                    status,
                    attempt,
                    retries,
                    sleep_t,
                )
                pause(sleep_t)
                continue
            return resp
        except requests.exceptions.RequestException as e:
            last_exc = e
            if attempt < retries:
                sleep_t = min(
                    policy.backoff_base**attempt, policy.backoff_max
                ) + random.uniform(0, 0.6)
                logger.warning(
                    "%s: %s, %d/%d, %.1fs",
                    _redact_url(url),
                    type(e).__name__,
                    attempt,
                    retries,
                    sleep_t,
                )
                pause(sleep_t)
                continue
            logger.error("%s: %s — %s", _redact_url(url), type(e).__name__, e)
            return None
    if last_exc:
        logger.error("%s: попытки исчерпаны — %s", _redact_url(url), last_exc)
    return None


def http_get(
    session, url, *, timeout, headers=None, retries=1, policy=None, logger=api_log
):
    return http_request(
        "GET",
        session,
        url,
        timeout=timeout,
        headers=headers,
        retries=retries,
        policy=policy,
        logger=logger,
    )


def http_post(
    session,
    url,
    *,
    timeout,
    headers=None,
    json_body=None,
    retries=1,
    policy=None,
    logger=api_log,
):
    return http_request(
        "POST",
        session,
        url,
        timeout=timeout,
        headers=headers,
        json_body=json_body,
        retries=retries,
        policy=policy,
        logger=logger,
    )


class SourceHealth:
    def __init__(self, threshold: int = 2):
        self.threshold = threshold
        self.failures: Dict[str, int] = {}
        self.disabled: set = set()
        self._lock = threading.Lock()

    def is_enabled(self, name: str) -> bool:
        return name not in self.disabled

    def success(self, name: str) -> None:
        with self._lock:
            self.failures[name] = 0

    def failure(self, name: str) -> None:
        with self._lock:
            n = self.failures.get(name, 0) + 1
            self.failures[name] = n
            if n >= self.threshold and name not in self.disabled:
                self.disabled.add(name)
                exp_log.warning("Источник '%s' отключён после %d неудач", name, n)
