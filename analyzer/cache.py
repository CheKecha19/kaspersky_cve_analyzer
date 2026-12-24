# cache.py
from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Optional


class SqliteCache:
    def __init__(self, path: str, ttl: int):
        self.path = path
        self.ttl = ttl
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT, ts REAL)"
        )
        self._db.commit()

    def get(self, key: str, max_age=None) -> Optional[dict]:
        with self._lock:
            row = self._db.execute("SELECT v, ts FROM kv WHERE k = ?", (key,)).fetchone()
        if not row:
            return None
        value, ts = row
        if time.time() - ts > (self.ttl if max_age is None else min(max_age, self.ttl)):
            with self._lock:
                self._db.execute("DELETE FROM kv WHERE k = ?", (key,))
                self._db.commit()
            return None
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return None

    def set(self, key: str, value: dict) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO kv (k, v, ts) VALUES (?, ?, ?)",
                (key, json.dumps(value, ensure_ascii=False), time.time()),
            )

    def flush(self, force: bool = False) -> None:
        with self._lock:
            self._db.commit()

    def evict_expired(self) -> int:
        cutoff = time.time() - self.ttl
        with self._lock:
            cur = self._db.execute("DELETE FROM kv WHERE ts < ?", (cutoff,))
            self._db.commit()
        return cur.rowcount

    def clear(self):
        with self._lock:
            self._db.execute("DELETE FROM kv")

    def close(self) -> None:
        try:
            self._db.commit()
            self._db.close()
        except Exception:
            pass
