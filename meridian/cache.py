"""SQLite cache for external lookups.

Every collector query goes through Cache.get_or_fetch(). Cache key is a
tuple of (collector_name, query_key). TTL defaults to 7 days but can be
overridden per lookup. Payloads are stored as JSON.

Reruns against the same seed are ~100x faster once warmed.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

DEFAULT_TTL = 7 * 24 * 3600  # 7 days


class Cache:
    def __init__(self, path: str | Path = "~/.meridian/cache.sqlite") -> None:
        self.path = Path(str(path)).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cache (
                collector TEXT NOT NULL,
                key TEXT NOT NULL,
                ts REAL NOT NULL,
                ttl REAL NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (collector, key)
            )
            """
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_cache_ts ON cache(ts)")

    def get(self, collector: str, key: str, ttl: float = DEFAULT_TTL) -> Any | None:
        row = self._conn.execute(
            "SELECT ts, payload FROM cache WHERE collector=? AND key=?",
            (collector, key),
        ).fetchone()
        if not row:
            return None
        ts, payload = row
        if time.time() - ts > ttl:
            return None
        try:
            return json.loads(payload)
        except json.JSONDecodeError:
            return None

    def put(self, collector: str, key: str, value: Any, ttl: float = DEFAULT_TTL) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO cache (collector, key, ts, ttl, payload) VALUES (?,?,?,?,?)",
            (collector, key, time.time(), ttl, json.dumps(value, default=str)),
        )

    async def get_or_fetch(
        self,
        collector: str,
        key: str,
        fetch: Callable[[], Awaitable[Any]],
        ttl: float = DEFAULT_TTL,
    ) -> Any:
        cached = self.get(collector, key, ttl)
        if cached is not None:
            return cached
        value = await fetch()
        if value is not None:
            self.put(collector, key, value, ttl)
        return value

    def purge_expired(self) -> int:
        cur = self._conn.execute("DELETE FROM cache WHERE ts + ttl < ?", (time.time(),))
        return cur.rowcount

    def stats(self) -> dict:
        total = self._conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
        by_col = dict(self._conn.execute(
            "SELECT collector, COUNT(*) FROM cache GROUP BY collector"
        ).fetchall())
        return {"total": total, "by_collector": by_col, "path": str(self.path)}

    def close(self) -> None:
        self._conn.close()
