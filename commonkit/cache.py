"""SQLite-backed lookup cache, shared with meridian."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

DEFAULT_TTL = 7 * 24 * 3600


class Cache:
    def __init__(self, path: str | Path = "~/.attacksuite/cache.sqlite") -> None:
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
            "INSERT OR REPLACE INTO cache (ns, key, ts, ttl, payload) VALUES (?,?,?,?,?)",
            (ns, key, time.time(), ttl, json.dumps(value, default=str)),
        )

    async def get_or_fetch(
        self, ns: str, key: str, fetch: Callable[[], Awaitable[Any]],
        ttl: float = DEFAULT_TTL,
    ) -> Any:
        cached = self.get(ns, key, ttl)
        if cached is not None:
            return cached
        value = await fetch()
        if value is not None:
            self.put(ns, key, value, ttl)
        return value

    def close(self) -> None:
        self._conn.close()
