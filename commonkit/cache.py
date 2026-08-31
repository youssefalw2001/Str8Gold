"""SQLite-backed lookup cache shared across all tools.

Column names use ``ns`` (namespace) as the partition key — tools pass their
own tool/collector name as ``ns``.  Meridian uses the same class directly.

Features:
  - WAL journal for concurrent readers
  - TTL-based expiration (default 7 days)
  - ``get_or_fetch()`` async helper — cache-aside in one call
  - ``purge_expired()`` to garbage-collect stale rows
  - ``stats()`` for diagnostics
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

DEFAULT_TTL = 7 * 24 * 3600  # 7 days


class Cache:
    def __init__(self, path: str | Path = "~/.str8gold/cache.sqlite") -> None:
        self.path = Path(str(path)).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cache (
                ns TEXT NOT NULL,
                key TEXT NOT NULL,
                ts REAL NOT NULL,
                ttl REAL NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (ns, key)
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_cache_ts ON cache(ts)"
        )

    # --- read / write -------------------------------------------------------

    def get(self, ns: str, key: str, ttl: float = DEFAULT_TTL) -> Any | None:
        row = self._conn.execute(
            "SELECT ts, payload FROM cache WHERE ns=? AND key=?", (ns, key),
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

    def put(self, ns: str, key: str, value: Any, ttl: float = DEFAULT_TTL) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO cache (ns, key, ts, ttl, payload) "
            "VALUES (?,?,?,?,?)",
            (ns, key, time.time(), ttl, json.dumps(value, default=str)),
        )

    async def get_or_fetch(
        self,
        ns: str,
        key: str,
        fetch: Callable[[], Awaitable[Any]],
        ttl: float = DEFAULT_TTL,
    ) -> Any:
        cached = self.get(ns, key, ttl)
        if cached is not None:
            return cached
        value = await fetch()
        if value is not None:
            self.put(ns, key, value, ttl)
        return value

    # --- maintenance --------------------------------------------------------

    def purge_expired(self) -> int:
        """Delete rows whose TTL has elapsed.  Returns number of rows removed."""
        cur = self._conn.execute(
            "DELETE FROM cache WHERE ts + ttl < ?", (time.time(),)
        )
        return cur.rowcount

    def stats(self) -> dict:
        """Return total rows and per-namespace breakdown."""
        total = self._conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
        by_ns = dict(
            self._conn.execute(
                "SELECT ns, COUNT(*) FROM cache GROUP BY ns"
            ).fetchall()
        )
        return {"total": total, "by_namespace": by_ns, "path": str(self.path)}

    def close(self) -> None:
        self._conn.close()
