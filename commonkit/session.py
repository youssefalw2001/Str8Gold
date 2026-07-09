"""aiohttp session builder used across every tool.

Permissive TLS by default (we're auditing, not trusting). Connection
pooling tuned for concurrent probing. Rotating User-Agent optional.
"""
from __future__ import annotations

import random
import ssl
from typing import Iterable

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
        limit=concurrency, ttl_dns_cache=300,
        ssl=_tls_context(verify_tls), force_close=False,
    )
    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    return aiohttp.ClientSession(
        connector=connector, headers=headers, timeout=timeout,
        trust_env=True,
    )
