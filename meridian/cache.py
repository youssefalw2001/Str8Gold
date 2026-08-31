"""Meridian cache — thin re-export of the shared commonkit Cache.

All meridian collectors import ``from meridian.cache import Cache``.
This shim keeps those imports working while the real implementation
lives in commonkit.cache.

Default path is overridden to ``~/.meridian/cache.sqlite`` for backward
compatibility with existing meridian cache files.
"""
from __future__ import annotations

from commonkit.cache import Cache as _Cache, DEFAULT_TTL  # noqa: F401


class Cache(_Cache):
    """Meridian-specific cache with default path pointing to ~/.meridian/."""

    def __init__(self, path: str | None = None) -> None:
        super().__init__(path or "~/.meridian/cache.sqlite")


__all__ = ["Cache", "DEFAULT_TTL"]
