"""aiohttp session builder used across every tool.

Permissive TLS by default (we're auditing, not trusting). Connection
pooling tuned for concurrent probing. Rotating User-Agent optional.

Two interfaces:
  - ``build_session()``  → returns a bare ``ClientSession`` (caller owns close)
  - ``managed_session()`` → async context manager that auto-closes
"""
from __future__ import annotations

import random
import ssl
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import aiohttp

DEFAULT_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
}

USER_AGENTS = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
]


def _tls_context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_session(
    *,
    concurrency: int = 32,
    verify_tls: bool = False,
    user_agent: str | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout_seconds: float = 15.0,
    proxy: str | None = None,
    rotate_ua: bool = False,
) -> aiohttp.ClientSession:
    """Return a session.  Caller is responsible for ``await session.close()``."""
    headers = dict(DEFAULT_HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    if user_agent:
        headers["User-Agent"] = user_agent
    elif rotate_ua:
        headers["User-Agent"] = random.choice(USER_AGENTS)
    else:
        headers["User-Agent"] = USER_AGENTS[0]

    connector = aiohttp.TCPConnector(
        limit=concurrency,
        limit_per_host=max(4, concurrency // 4),
        ttl_dns_cache=300,
        ssl=_tls_context(verify_tls),
        force_close=False,
        enable_cleanup_closed=True,
    )
    timeout = aiohttp.ClientTimeout(
        total=timeout_seconds,
        connect=timeout_seconds / 3,
        sock_read=timeout_seconds,
    )
    return aiohttp.ClientSession(
        connector=connector,
        headers=headers,
        timeout=timeout,
        trust_env=True,
        auto_decompress=True,
    )


@asynccontextmanager
async def managed_session(**kwargs: Any) -> AsyncIterator[aiohttp.ClientSession]:
    """Context-managed variant — session is closed on exit.

    Accepts all the same kwargs as ``build_session()``.
    """
    session = build_session(**kwargs)
    try:
        yield session
    finally:
        await session.close()
