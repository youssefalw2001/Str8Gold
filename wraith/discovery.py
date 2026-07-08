"""Endpoint discovery for wraith.

Combines three approaches:
  1. Same-origin link crawl from the seed URL (JS + HTML)
  2. Admin/API path wordlist against the origin
  3. OpenAPI/Swagger/GraphQL introspection if surfaced

Returns a de-duplicated list of URLs to probe.
"""
from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import urljoin, urlparse

import aiohttp

from commonkit.wordlists import ADMIN_PATHS

_HREF = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_URL_IN_JS = re.compile(r"""["'](/[a-zA-Z0-9\-._~/]+)["']""")


async def discover(
    session: aiohttp.ClientSession,
    seed_url: str,
    *,
    wordlist: list[str] | None = None,
    crawl: bool = True,
) -> list[str]:
    origin = _origin(seed_url)
    seen: set[str] = set()
    endpoints: set[str] = {seed_url}

    if crawl:
        crawled = await _crawl(session, seed_url, origin, seen)
        endpoints.update(crawled)

    # Wordlist paths
    for p in (wordlist or ADMIN_PATHS):
        endpoints.add(urljoin(origin, p))

    # Try openapi + swagger + graphql schema
    for well_known in ("/openapi.json", "/swagger.json", "/api-docs",
                       "/v2/api-docs", "/.well-known/openapi.json"):
        try:
            spec_url = urljoin(origin, well_known)
            async with session.get(spec_url, allow_redirects=True) as r:
                if r.status == 200 and "json" in r.headers.get("Content-Type", ""):
                    spec = await r.json(content_type=None)
                    endpoints.update(_endpoints_from_openapi(spec, origin))
        except Exception:
            continue

    return sorted(endpoints)


async def _crawl(
    session: aiohttp.ClientSession, seed_url: str, origin: str,
    seen: set[str], max_pages: int = 20,
) -> set[str]:
    """Very shallow same-origin crawl."""
    frontier = [seed_url]
    found: set[str] = set()
    while frontier and len(seen) < max_pages:
        url = frontier.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            async with session.get(url, allow_redirects=True) as r:
                if r.status >= 400:
                    continue
                body = await r.text(errors="replace")
                for m in set(_HREF.findall(body)):
                    absolute = urljoin(url, m)
                    if _origin(absolute) == origin:
                        found.add(absolute.split("#")[0].split("?")[0])
                        if len(seen) < max_pages and absolute not in seen:
                            frontier.append(absolute)
                for m in set(_URL_IN_JS.findall(body)):
                    absolute = urljoin(origin, m)
                    found.add(absolute)
        except Exception:
            continue
    return found


def _endpoints_from_openapi(spec: dict, origin: str) -> set[str]:
    endpoints: set[str] = set()
    servers = spec.get("servers", [{"url": origin}])
    base = servers[0].get("url", origin) if servers else origin
    if not base.startswith("http"):
        base = urljoin(origin, base)
    paths = spec.get("paths") or {}
    for path in paths.keys():
        endpoints.add(urljoin(base + "/", path.lstrip("/")))
    return endpoints


def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"
