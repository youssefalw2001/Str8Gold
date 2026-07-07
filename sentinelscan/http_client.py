"""Shared async HTTP surface with scanner-friendly defaults."""
from __future__ import annotations

import asyncio
import ssl
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import aiohttp

from .config import DEFAULT_TIMEOUT, MAX_ASSET_BYTES, USER_AGENT


def _permissive_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


@asynccontextmanager
async def build_session(
    concurrency: int = 20,
    timeout: float = DEFAULT_TIMEOUT,
    verify_tls: bool = False,
) -> AsyncIterator[aiohttp.ClientSession]:
    connector = aiohttp.TCPConnector(
        limit=concurrency,
        limit_per_host=max(4, concurrency // 4),
        ssl=_permissive_ssl_context() if not verify_tls else True,
        ttl_dns_cache=300,
        enable_cleanup_closed=True,
    )
    timeout_cfg = aiohttp.ClientTimeout(
        total=timeout,
        connect=timeout / 3,
        sock_read=timeout,
    )
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    async with aiohttp.ClientSession(
        connector=connector,
        timeout=timeout_cfg,
        headers=headers,
        trust_env=True,
        auto_decompress=True,
    ) as session:
        yield session


async def fetch(
    session: aiohttp.ClientSession,
    url: str,
    method: str = "GET",
    max_bytes: int = MAX_ASSET_BYTES,
    allow_redirects: bool = True,
    **kwargs: Any,
) -> tuple[int, dict[str, str], bytes, str] | None:
    """Return (status, lowercased_headers, body_bytes, final_url) or None on transport error."""
    try:
        async with session.request(
            method, url, allow_redirects=allow_redirects, **kwargs
        ) as resp:
            body = bytearray()
            async for chunk in resp.content.iter_chunked(65536):
                body.extend(chunk)
                if len(body) >= max_bytes:
                    break
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, bytes(body), str(resp.url)
    except (aiohttp.ClientError, asyncio.TimeoutError, ssl.SSLError, OSError, ValueError):
        return None
