"""Cacheable endpoint discovery.

Two jobs:
  1. Fingerprint the target's caching layer(s) from a single request:
     Cloudflare, Fastly, Akamai, CloudFront, Varnish, nginx-cache,
     Cloudfront-CDN, generic reverse-proxy. Header + Server-banner
     inference.
  2. Shallow same-origin crawl to enumerate URLs, then classify each
     one by cacheability. Static assets (.js/.css/.png) are dropped —
     they cache fine. Dynamic endpoints (2xx with private/no-cache) are
     dropped. What we keep: endpoints that look cacheable (Cache-Control
     public, s-maxage, X-Cache: HIT, Age > 0) OR endpoints whose
     Cache-Control was absent (default caching behavior often kicks in
     upstream).
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

import aiohttp
from bs4 import BeautifulSoup

log = logging.getLogger("hydra.discovery")

_CACHE_HEADERS = (
    "x-cache", "x-cache-status", "cf-cache-status", "x-served-by",
    "x-varnish", "age", "via", "x-cache-hits", "x-cache-key",
    "x-fastly-request-id", "x-amz-cf-id", "x-amz-cf-pop",
    "x-akamai-transformed", "x-edge-location",
)

_CDN_SIGNATURES = {
    "cloudflare": ("cf-ray", "cf-cache-status", "server: cloudflare"),
    "fastly": ("x-served-by", "x-fastly", "fastly"),
    "akamai": ("akamai", "x-akamai", "x-check-cacheable"),
    "cloudfront": ("x-amz-cf-id", "cloudfront"),
    "varnish": ("x-varnish", "via: 1.1 varnish"),
    "nginx-cache": ("x-cache: hit from nginx", "x-nginx-cache"),
    "vercel": ("x-vercel-cache", "x-vercel-id"),
    "netlify": ("x-nf-request-id",),
    "sucuri": ("x-sucuri-cache", "sucuri"),
}


@dataclass
class Endpoint:
    url: str
    status: int
    cache_indicators: dict[str, str]
    is_cached: bool
    is_probably_cacheable: bool
    content_type: str
    body_length: int


@dataclass
class Discovery:
    base_url: str
    origin: str
    cdns_detected: list[str] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    baseline_headers: dict[str, str] = field(default_factory=dict)
    caching_layer_notes: list[str] = field(default_factory=list)


def _detect_cdns(headers: dict[str, str], body_prefix: str) -> list[str]:
    header_blob = "\n".join(
        f"{k.lower()}: {v.lower()}" for k, v in headers.items()
    )
    detected = []
    for name, sigs in _CDN_SIGNATURES.items():
        for sig in sigs:
            if sig in header_blob:
                detected.append(name)
                break
    return detected


def _is_cached(headers: dict[str, str]) -> bool:
    xc = (headers.get("X-Cache", "") + headers.get("CF-Cache-Status", "") +
          headers.get("X-Cache-Status", "")).lower()
    if "hit" in xc:
        return True
    age = headers.get("Age", "0")
    try:
        if int(age) > 0:
            return True
    except (ValueError, TypeError):
        pass
    return False


def _looks_cacheable(headers: dict[str, str]) -> bool:
    cc = headers.get("Cache-Control", "").lower()
    if "no-store" in cc or "private" in cc:
        return False
    if "public" in cc or "max-age" in cc or "s-maxage" in cc:
        return True
    # Absent Cache-Control: CDN default may still cache it
    if _is_cached(headers):
        return True
    # Static-looking content-type
    ct = headers.get("Content-Type", "").lower()
    return any(t in ct for t in ("html", "json", "javascript", "css", "xml"))


def _extract_links(html: str, base: str, origin: str) -> set[str]:
    urls: set[str] = set()
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return urls
    for tag in soup.find_all(["a", "link", "script", "form", "iframe"]):
        href = (tag.get("href") or tag.get("src") or tag.get("action") or "").strip()
        if not href or href.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
            continue
        absolute = urljoin(base, href)
        parsed = urlparse(absolute)
        if f"{parsed.scheme}://{parsed.netloc}" == origin:
            # drop fragment and normalize
            urls.add(absolute.split("#", 1)[0])
    return urls


async def _probe(
    session: aiohttp.ClientSession, url: str, timeout: float = 10.0,
) -> Endpoint | None:
    try:
        async with session.get(url, allow_redirects=False,
                                timeout=aiohttp.ClientTimeout(total=timeout)) as r:
            body = await r.content.read(65535)
            headers = dict(r.headers)
    except Exception as e:
        log.debug("probe %s failed: %s", url, e)
        return None
    return Endpoint(
        url=url,
        status=r.status,
        cache_indicators={k: v for k, v in headers.items()
                           if k.lower() in _CACHE_HEADERS},
        is_cached=_is_cached(headers),
        is_probably_cacheable=_looks_cacheable(headers),
        content_type=headers.get("Content-Type", ""),
        body_length=len(body),
    )


async def discover(
    session: aiohttp.ClientSession, base_url: str,
    *, max_endpoints: int = 25,
) -> Discovery:
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    disc = Discovery(base_url=base_url, origin=origin)
    root = await _probe(session, base_url)
    if not root:
        return disc

    # Re-fetch just for headers + body prefix for CDN fingerprint
    try:
        async with session.get(base_url, allow_redirects=False,
                                 timeout=aiohttp.ClientTimeout(total=10)) as r:
            body_prefix = (await r.content.read(8192)).decode("utf-8", "replace")
            headers = dict(r.headers)
    except Exception:
        body_prefix, headers = "", {}
    disc.baseline_headers = headers
    disc.cdns_detected = _detect_cdns(headers, body_prefix)

    if disc.cdns_detected:
        disc.caching_layer_notes.append(
            f"CDN(s) detected: {', '.join(disc.cdns_detected)}"
        )

    # Shallow crawl
    seen: set[str] = {base_url}
    frontier: list[str] = [base_url]
    while frontier and len(disc.endpoints) < max_endpoints:
        u = frontier.pop(0)
        ep = await _probe(session, u)
        if ep is None:
            continue
        if ep.is_probably_cacheable or ep.is_cached or u == base_url:
            disc.endpoints.append(ep)
        # Extract links from HTML pages
        if "html" in ep.content_type.lower():
            try:
                async with session.get(u, timeout=aiohttp.ClientTimeout(total=10)) as r:
                    body = await r.text(errors="replace")
            except Exception:
                continue
            for link in _extract_links(body, u, origin):
                if link not in seen and len(seen) < max_endpoints * 3:
                    seen.add(link)
                    # Only enqueue non-static, non-asset URLs
                    if not re.search(
                        r"\.(?:js|css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|mp4|webm|pdf)"
                        r"(?:\?|$)", link.lower(),
                    ):
                        frontier.append(link)
    return disc
