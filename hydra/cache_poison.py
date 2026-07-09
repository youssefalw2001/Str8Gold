"""Unkeyed header cache poisoning probes.

Full catalog of hop-by-hop / infrastructure headers that shouldn't
alter cached content but sometimes do — Kettle's canonical list plus
newer variants surfaced in recent bug bounties.

Detection method (non-destructive):

  For each candidate header:
    1. baseline_response  = GET url?_cb=<rand-1>       (no injection)
    2. poisoned_response  = GET url?_cb=<rand-2>       (with header)
    3. clean_response     = GET url?_cb=<rand-2>       (no header, same URL)

  A finding fires when:
    - Injected value appears in the poisoned response body OR reflected
      into a response header (self-reflection is enough for a report).
    - The 3rd fetch (clean but same URL) also returns the injected
      value: cache is confirmed poisoned for other visitors.
      => CRITICAL

  A weaker finding (HIGH) fires when the poisoning reflected in the
  poisoned response but not the clean re-fetch — the reflection is
  there, just wasn't cached in this cache tier.
"""
from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode

import aiohttp

from commonkit.report import Finding, Severity

log = logging.getLogger("hydra.cache_poison")

# Canonical unkeyed-header catalog. Order is intentional: highest-payoff first.
UNKEYED_HEADERS: list[tuple[str, str]] = [
    # value type is either "host" (attacker.com) or "url" (full URL) or "scheme"
    ("X-Forwarded-Host", "host"),
    ("X-Forwarded-Scheme", "scheme"),
    ("X-Forwarded-Proto", "scheme"),
    ("X-Forwarded-Port", "port"),
    ("X-Forwarded-Ssl", "onoff"),
    ("X-Forwarded-Server", "host"),
    ("X-Forwarded-For", "ip"),
    ("Forwarded", "forwarded"),
    ("X-Host", "host"),
    ("X-Original-URL", "url"),
    ("X-Rewrite-URL", "url"),
    ("X-Override-URL", "url"),
    ("X-HTTP-Host-Override", "host"),
    ("X-Original-Host", "host"),
    ("X-Backend-Server", "host"),
    ("X-Real-IP", "ip"),
    ("X-Real-Host", "host"),
    ("X-Server-Path", "url"),
    ("X-Custom-IP-Authorization", "ip"),
    ("CF-Connecting-IP", "ip"),
    ("True-Client-IP", "ip"),
    ("X-Cluster-Client-IP", "ip"),
    ("X-Cache-Key", "url"),
    ("X-Trace-URL", "url"),
    ("X-URL", "url"),
    ("X-Envoy-Original-URL", "url"),
]


@dataclass
class PoisonProbe:
    header_name: str
    header_value: str
    marker: str          # unique random string embedded in header_value
    kind: str            # "host" / "url" / "scheme" / etc.


def _random_marker() -> str:
    return "h" + secrets.token_hex(6)


def _bust(url: str) -> str:
    """Add a cache-buster to force the origin/CDN to miss."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params["_cb"] = [_random_marker()]
    new_query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _build_value(kind: str, marker: str) -> str:
    domain = f"{marker}.attacker-poison.example"
    if kind == "host":
        return domain
    if kind == "scheme":
        return f"http{marker[:3]}"        # bogus scheme carrying the marker
    if kind == "port":
        return "31337"
    if kind == "onoff":
        return f"on-{marker}"
    if kind == "ip":
        return f"127.0.0.{marker[:2].encode().hex()[:2]}"
    if kind == "forwarded":
        return f'for=127.0.0.1;host={domain};proto=http'
    if kind == "url":
        return f"/hydra-{marker}"
    return marker


def _make_probes() -> list[PoisonProbe]:
    probes: list[PoisonProbe] = []
    for name, kind in UNKEYED_HEADERS:
        marker = _random_marker()
        probes.append(PoisonProbe(
            header_name=name, header_value=_build_value(kind, marker),
            marker=marker, kind=kind,
        ))
    return probes


async def _fetch(
    session: aiohttp.ClientSession, url: str,
    *, extra_headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, str, dict[str, str]]:
    try:
        async with session.get(
            url, headers=extra_headers or {},
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as r:
            body = await r.text(errors="replace")
            return r.status, body, dict(r.headers)
    except Exception as e:
        log.debug("fetch %s failed: %s", url, e)
        return 0, "", {}


def _marker_reflected(marker: str, body: str, headers: dict[str, str]) -> tuple[bool, str]:
    if marker in body:
        idx = body.find(marker)
        return True, f"body@{idx}"
    for k, v in headers.items():
        if marker in v:
            return True, f"header:{k}"
    return False, ""


async def probe_url(
    session: aiohttp.ClientSession, url: str,
    *, probes: list[PoisonProbe] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    probes = probes or _make_probes()

    for p in probes:
        # 1. baseline for this specific URL
        url_a = _bust(url)
        status_a, body_a, headers_a = await _fetch(session, url_a)
        if status_a == 0:
            continue

        # 2. poisoned fetch with the same cache-busted URL
        url_b = _bust(url)
        status_b, body_b, headers_b = await _fetch(
            session, url_b, extra_headers={p.header_name: p.header_value},
        )
        if status_b == 0:
            continue

        reflected, where = _marker_reflected(p.marker, body_b, headers_b)
        if not reflected:
            continue

        # 3. Confirm cache poisoning: re-fetch url_b clean and see if marker survives
        status_c, body_c, headers_c = await _fetch(session, url_b)
        cache_confirmed, where_c = _marker_reflected(p.marker, body_c, headers_c)

        if cache_confirmed:
            findings.append(Finding(
                tool="hydra", module="cache_poison",
                severity=Severity.CRITICAL, target=url,
                title=(f"Confirmed cache poisoning via '{p.header_name}' "
                       f"(reflection persists across clean re-fetch)"),
                evidence={
                    "header_name": p.header_name,
                    "header_value": p.header_value,
                    "marker": p.marker,
                    "reflected_in_poisoned": where,
                    "reflected_in_clean_refetch": where_c,
                    "status_baseline": status_a,
                    "status_poisoned": status_b,
                    "status_clean_refetch": status_c,
                    "cache_headers": {
                        k: v for k, v in headers_c.items()
                        if k.lower() in ("x-cache", "cf-cache-status",
                                         "age", "via", "x-varnish")
                    },
                },
                reproduction=(
                    f"# Cache-buster to force miss:\n"
                    f"curl -sk '{url_b}' -H '{p.header_name}: {p.header_value}'\n"
                    f"# Then confirm poisoning affects everyone:\n"
                    f"curl -sk '{url_b}'"
                ),
                remediation=(
                    f"Add '{p.header_name}' to the cache key OR strip it at the "
                    f"CDN edge before it reaches the origin. Cloudflare cache-key "
                    f"customization / Varnish req.http.hash_data() / Fastly "
                    f"req.hash both support this."
                ),
            ))
        else:
            findings.append(Finding(
                tool="hydra", module="cache_poison",
                severity=Severity.HIGH, target=url,
                title=(f"Header reflection via '{p.header_name}' "
                       f"(not cached in this tier — still a poisoning vector)"),
                evidence={
                    "header_name": p.header_name,
                    "header_value": p.header_value,
                    "marker": p.marker,
                    "reflected_at": where,
                    "status_baseline": status_a,
                    "status_poisoned": status_b,
                },
                reproduction=(
                    f"curl -sk '{url_b}' -H '{p.header_name}: {p.header_value}'"
                ),
                remediation=(
                    f"The '{p.header_name}' header is being reflected in the "
                    f"response but not currently cached. Any caching layer "
                    f"added upstream (nginx cache, CDN) will make this a "
                    f"CRITICAL. Add the header to the cache key OR sanitize "
                    f"it at the origin."
                ),
            ))
    return findings
