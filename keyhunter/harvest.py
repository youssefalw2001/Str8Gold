"""Harvest client-shipped assets — current bundle + optional Wayback snapshots.

The Wayback pass is where secrets that got 'rotated' but never truly rotated
live — deploys push a new bundle to remove the leaked key, but archive.org
still serves the old snapshot for years, and the key is still valid until
someone actually revokes it upstream. Real security teams check both.
"""
from __future__ import annotations

import asyncio
import re
import ssl
from contextlib import asynccontextmanager
from typing import AsyncIterator
from urllib.parse import urljoin, urlparse

import aiohttp
from bs4 import BeautifulSoup

_UA = "KeyHunter/1.0 (+audit)"
_CHUNK_RE = re.compile(
    r"['\"]/((?:_?next|static|assets|js|chunks|dist|build)/[^'\"\\s]{1,200}\.js)['\"]"
)


def _ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


@asynccontextmanager
async def session(
    concurrency: int = 20, timeout: float = 20.0,
) -> AsyncIterator[aiohttp.ClientSession]:
    connector = aiohttp.TCPConnector(
        limit=concurrency, ssl=_ssl_ctx(), ttl_dns_cache=300,
        enable_cleanup_closed=True,
    )
    tc = aiohttp.ClientTimeout(total=timeout, connect=timeout / 3)
    async with aiohttp.ClientSession(
        connector=connector, timeout=tc,
        headers={"User-Agent": _UA, "Accept": "*/*"},
        trust_env=True, auto_decompress=True,
    ) as s:
        yield s


async def _fetch(s: aiohttp.ClientSession, url: str) -> tuple[str, str] | None:
    try:
        async with s.get(url) as resp:
            if resp.status != 200:
                return None
            body = await resp.read()
            return str(resp.url), body.decode("utf-8", errors="replace")
    except Exception:
        return None



async def _wayback_snapshots(
    s: aiohttp.ClientSession, url: str, limit: int = 15,
) -> list[str]:
    cdx = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={url}&output=json&fl=timestamp,original"
        f"&limit={limit}&filter=statuscode:200&collapse=timestamp:6"
    )
    try:
        async with s.get(cdx) as resp:
            if resp.status != 200:
                return []
            rows = await resp.json(content_type=None)
    except Exception:
        return []
    if not rows or len(rows) < 2:
        return []
    out: list[str] = []
    for row in rows[1:]:
        if len(row) < 2:
            continue
        ts, orig = row[0], row[1]
        out.append(f"https://web.archive.org/web/{ts}id_/{orig}")
    return out


async def harvest(
    target: str, s: aiohttp.ClientSession,
    include_wayback: bool = False, wayback_limit: int = 10,
) -> dict[str, str]:
    """Return {asset_url: content}."""
    assets: dict[str, str] = {}
    result = await _fetch(s, target)
    if not result:
        return assets
    root_url, html = result
    assets[root_url] = html
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    inline_idx = 0
    to_fetch: list[str] = []
    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            to_fetch.append(urljoin(root_url + "/", src))
        else:
            inner = tag.string or "".join(str(c) for c in tag.contents)
            if inner and inner.strip():
                assets[f"{root_url}#inline:{inline_idx}"] = str(inner)
                inline_idx += 1

    for tag in soup.find_all("link"):
        rel = " ".join(tag.get("rel") or []).lower()
        as_attr = (tag.get("as") or "").lower()
        if "modulepreload" in rel or ("preload" in rel and as_attr == "script"):
            href = tag.get("href")
            if href:
                to_fetch.append(urljoin(root_url + "/", href))



    seen: set[str] = set()
    sem = asyncio.Semaphore(8)

    async def _grab(u: str) -> None:
        if u in seen:
            return
        seen.add(u)
        async with sem:
            r = await _fetch(s, u)
        if r:
            assets[r[0]] = r[1]

    await asyncio.gather(*(_grab(u) for u in to_fetch))

    # Second pass — chase webpack/next/vite chunks referenced from JS.
    for content in list(assets.values()):
        for m in _CHUNK_RE.finditer(content):
            chunk = urljoin(root_url + "/", "/" + m.group(1))
            await _grab(chunk)

    # Source maps — huge signal surface, ship original source strings.
    for asset_url, content in list(assets.items()):
        tail = "\n".join(content.splitlines()[-8:])
        if "sourceMappingURL=" not in tail:
            continue
        idx = tail.find("sourceMappingURL=") + len("sourceMappingURL=")
        ref = tail[idx:].strip().rstrip("*/").split()[0].strip()
        if not ref or ref.startswith("data:"):
            continue
        await _grab(urljoin(asset_url, ref))

    # Optional Wayback pass — hunt keys in old bundles that were 'rotated'
    # by pushing a new deploy but never actually revoked upstream.
    if include_wayback:
        snapshots = await _wayback_snapshots(s, target, limit=wayback_limit)
        for snap in snapshots:
            r = await _fetch(s, snap)
            if not r:
                continue
            snap_url, snap_html = r
            assets[snap_url] = snap_html
            try:
                snap_soup = BeautifulSoup(snap_html, "lxml")
            except Exception:
                snap_soup = BeautifulSoup(snap_html, "html.parser")
            for tag in snap_soup.find_all("script", src=True):
                src = tag["src"]
                if src.startswith("/"):
                    parsed = urlparse(snap_url)
                    js_url = f"{parsed.scheme}://{parsed.netloc}{src}"
                else:
                    js_url = urljoin(snap_url, src)
                await _grab(js_url)

    return assets
