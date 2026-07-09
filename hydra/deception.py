"""Web cache deception probes.

The attack: a CDN caches by URL extension. A user hits
/account/profile.css . The origin routes /account/profile.css to the
/account handler (some frameworks strip trailing "static-looking"
suffixes), which returns the currently-authenticated user's data
INCLUDING sensitive fields. The CDN caches it — permanently linked to
that URL — because /profile.css looks static. Any future visitor to
that URL gets the leaked profile.

Detection method (SAFE — non-authenticated probe):

  1. Establish a signature for the *expected* static-asset response
     using a real .css URL that definitely returns CSS (or a 404 with
     a known static-error signature).

  2. For each candidate authenticated-looking path (/api/me, /account,
     /profile, /user, /dashboard, /settings), attempt suffix-injection
     variants: /account/foo.css, /account/nonexistent.js,
     /account;.css, /account%2f.css, etc.

  3. If the response looks like a DYNAMIC endpoint (JSON, HTML with
     user-shaped fields, session-cookie response) BUT the URL is being
     treated as cacheable (X-Cache: HIT on second fetch, or
     Cache-Control: public), flag it.

We do NOT authenticate — this is a passive audit. The attack still
works against pre-existing cached entries from other users' sessions.
"""
from __future__ import annotations

import logging
import re
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

import aiohttp

from commonkit.diff import response_signature
from commonkit.report import Finding, Severity

log = logging.getLogger("hydra.deception")

# Paths that historically leak user data when accessed by an authenticated user
CANDIDATE_PATHS = [
    "/", "/account", "/account/", "/account/settings", "/account/profile",
    "/profile", "/profile/", "/user", "/user/", "/user/profile",
    "/me", "/api/me", "/api/user", "/api/user/profile", "/api/account",
    "/settings", "/dashboard", "/api/dashboard",
    "/orders", "/api/orders", "/payments", "/api/payments",
    "/api/v1/me", "/api/v2/me", "/api/v1/account", "/api/v2/account",
]

# Extensions the CDN is likely to treat as static/cacheable
STATIC_SUFFIXES = [
    ".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff2",
    ".txt", ".pdf", ".json", ".xml",
]

# Path-boundary tricks — what the framework might strip on the way to the handler
PATH_TRICKS = [
    "/{marker}{suffix}",           # simple append
    ";{marker}{suffix}",           # matrix-path parameter (Java Servlet)
    "/..{suffix}",                 # traversal-shaped
    "%2f{marker}{suffix}",         # url-encoded slash
    "%00{marker}{suffix}",         # null byte
    "%23{marker}{suffix}",         # url-encoded #
    "/{marker}%2f{suffix}",        # nested
]

# Signals that a response contains dynamic / user-shaped data
_DYNAMIC_SIGNALS = re.compile(
    r"\b(?:"
    r"email|username|user_id|userId|user-id|first_name|last_name|"
    r"session|csrf_token|api_key|access_token|token|"
    r"authenticated|logged.?in|profile|account_id|customer_id|"
    r"balance|orders|invoice|billing|address|phone_number"
    r")\b",
    re.IGNORECASE,
)


@dataclass
class DeceptionAttempt:
    original: str
    variant_url: str
    trick: str
    suffix: str


def _variants(base_url: str) -> list[DeceptionAttempt]:
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    marker = "hydra" + secrets.token_hex(3)
    out: list[DeceptionAttempt] = []
    for path in CANDIDATE_PATHS:
        original = urljoin(origin + "/", path.lstrip("/"))
        for suffix in STATIC_SUFFIXES:
            for trick in PATH_TRICKS:
                appended = trick.replace("{marker}", marker).replace("{suffix}", suffix)
                variant = original.rstrip("/") + appended
                out.append(DeceptionAttempt(
                    original=original, variant_url=variant,
                    trick=trick, suffix=suffix,
                ))
    return out


def _looks_dynamic(body: str, headers: dict[str, str]) -> bool:
    if not body:
        return False
    ct = headers.get("Content-Type", "").lower()
    if "json" in ct:
        return True
    matches = _DYNAMIC_SIGNALS.findall(body[:8000])
    return len(matches) >= 2


def _cache_hint(headers: dict[str, str]) -> str | None:
    """Return the specific header that indicated cacheability, or None."""
    xc = headers.get("X-Cache", "") + headers.get("CF-Cache-Status", "") + \
         headers.get("X-Cache-Status", "")
    if "HIT" in xc.upper():
        return f"cache-hit:{xc}"
    cc = headers.get("Cache-Control", "").lower()
    if "public" in cc or ("max-age" in cc and "no-store" not in cc and "private" not in cc):
        age = headers.get("Age", "")
        return f"cache-control:{cc} age:{age}"
    if headers.get("Age") and headers.get("Age") != "0":
        return f"age:{headers.get('Age')}"
    return None


async def _fetch(session: aiohttp.ClientSession, url: str) -> tuple[int, str, dict] | None:
    try:
        async with session.get(url, allow_redirects=False,
                                 timeout=aiohttp.ClientTimeout(total=10)) as r:
            body = await r.text(errors="replace")
            return r.status, body, dict(r.headers)
    except Exception as e:
        log.debug("fetch %s failed: %s", url, e)
        return None


async def probe_url(
    session: aiohttp.ClientSession, base_url: str,
    *, sample_size: int = 40,
) -> list[Finding]:
    findings: list[Finding] = []

    # Establish an "unknown static extension" baseline for signature comparison.
    # A URL that definitely doesn't exist, ending in .css — this is what a
    # correctly-configured server should return for our variants too.
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    control_url = f"{origin}/nonexistent-{secrets.token_hex(6)}.css"
    control = await _fetch(session, control_url)
    control_sig = response_signature(*control) if control else None

    variants = _variants(base_url)[:sample_size]
    seen: set[str] = set()

    for v in variants:
        if v.variant_url in seen:
            continue
        seen.add(v.variant_url)

        result = await _fetch(session, v.variant_url)
        if result is None:
            continue
        status, body, headers = result

        if status >= 400:
            continue
        if status in (301, 302, 303, 307, 308):
            continue

        variant_sig = response_signature(status, body, headers)
        # If the variant response is materially different from what a random
        # nonexistent .css URL returns, AND the body looks dynamic, AND the
        # CDN considers the URL cacheable — that's a deception hit.
        signature_different = control_sig is None or variant_sig != control_sig
        dynamic = _looks_dynamic(body, headers)
        cache_hint = _cache_hint(headers)

        if signature_different and dynamic:
            severity = Severity.CRITICAL if cache_hint else Severity.HIGH
            findings.append(Finding(
                tool="hydra", module="deception",
                severity=severity, target=base_url,
                title=(
                    f"Web cache deception surface: '{v.variant_url}' returned "
                    f"dynamic-looking content" +
                    (f" and is cacheable ({cache_hint})" if cache_hint else "")
                ),
                evidence={
                    "variant_url": v.variant_url,
                    "trick": v.trick,
                    "suffix": v.suffix,
                    "status": status,
                    "response_signature": variant_sig,
                    "control_url": control_url,
                    "control_signature": control_sig,
                    "cache_indicator": cache_hint,
                    "content_type": headers.get("Content-Type", ""),
                    "body_prefix": body[:400],
                    "cache_headers": {
                        k: v_ for k, v_ in headers.items()
                        if k.lower() in ("cache-control", "age", "via",
                                          "x-cache", "cf-cache-status")
                    },
                },
                reproduction=f"curl -sk '{v.variant_url}'",
                remediation=(
                    "Origin server should return 404 (or 400) for paths whose "
                    "final segment doesn't map to a real handler. If the "
                    "framework strips extensions to route requests, disable that. "
                    "Independently, tell the CDN not to cache URLs it "
                    "hasn't received a Vary or explicit Cache-Control for."
                ),
            ))
    return findings
