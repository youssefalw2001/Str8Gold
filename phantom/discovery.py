"""Discover OAuth/OIDC/SAML endpoints from a base URL.

Sources:
  - /.well-known/openid-configuration (OIDC discovery)
  - /.well-known/oauth-authorization-server (OAuth 2.0 metadata)
  - /oauth/authorize, /oauth2/authorize, /connect/authorize
  - /saml, /sso/saml, /saml2/metadata

SPA-router false-positive protection
------------------------------------
Single-page apps (Vite/React/Next/Nuxt) commonly return HTTP 200 with the
root index.html for ANY path via a catch-all client-side router. The old
authorize/token probes treated any 200/302/400 as 'endpoint present',
which flagged /oauth/authorize as real on any SPA-hosted site.

Fix: before probing, we fetch a guaranteed-nonexistent path and record
its response signature. Any authorize/token probe whose response matches
that signature is treated as a SPA catch-all and skipped. In addition,
authorize probes must show OAuth-ish content markers (JSON, OAuth
redirect chain, error=/client_id=/redirect_uri= in body) or hit a status
code that isn't the SPA baseline. Token probes must produce an OAuth
error body (invalid_request / invalid_client / invalid_grant / missing
parameter). SAML metadata probes already required specific XML strings
so they were safe.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import aiohttp

from commonkit.diff import response_signature


OIDC_WELL_KNOWN = [
    "/.well-known/openid-configuration",
    "/.well-known/openid_configuration",
    "/.well-known/oauth-authorization-server",
]

OAUTH_AUTHORIZE_PATHS = [
    "/oauth/authorize", "/oauth2/authorize", "/oauth2/v1/authorize",
    "/connect/authorize", "/authorize", "/auth", "/login/oauth/authorize",
]

OAUTH_TOKEN_PATHS = [
    "/oauth/token", "/oauth2/token", "/oauth2/v1/token", "/token",
    "/connect/token",
]

SAML_PATHS = [
    "/saml/metadata", "/saml2/metadata", "/sso/saml/metadata",
    "/saml", "/sso/saml", "/saml/acs", "/saml/consume",
    "/simplesaml/module.php/saml/sp/metadata.php",
]


@dataclass
class AuthEndpoints:
    base_url: str
    oidc_config: dict[str, Any] | None = None
    authorize_url: str | None = None
    token_url: str | None = None
    jwks_uri: str | None = None
    issuer: str | None = None
    userinfo_url: str | None = None
    saml_metadata_url: str | None = None
    saml_acs_url: str | None = None
    supported_response_types: list[str] = field(default_factory=list)
    supported_grant_types: list[str] = field(default_factory=list)
    supported_pkce_methods: list[str] = field(default_factory=list)


async def discover(session: aiohttp.ClientSession, base_url: str) -> AuthEndpoints:
    ep = AuthEndpoints(base_url=base_url)

    # 0. Capture the SPA-catch-all baseline: fetch a random guaranteed-
    #    nonexistent path and record its (status, denoised-body,
    #    filtered-headers) signature. Any authorize/token probe whose
    #    response matches this signature is treated as a SPA catch-all
    #    hit, not a real endpoint.
    spa_sig = await _spa_baseline(session, base_url)

    # 1. OIDC / OAuth well-known
    for path in OIDC_WELL_KNOWN:
        url = urljoin(base_url, path)
        try:
            async with session.get(url,
                timeout=aiohttp.ClientTimeout(total=8)) as r:
                if r.status == 200:
                    data = await r.json(content_type=None)
                    if isinstance(data, dict) and "issuer" in data:
                        ep.oidc_config = data
                        ep.authorize_url = data.get("authorization_endpoint")
                        ep.token_url = data.get("token_endpoint")
                        ep.jwks_uri = data.get("jwks_uri")
                        ep.issuer = data.get("issuer")
                        ep.userinfo_url = data.get("userinfo_endpoint")
                        ep.supported_response_types = data.get(
                            "response_types_supported", []) or []
                        ep.supported_grant_types = data.get(
                            "grant_types_supported", []) or []
                        ep.supported_pkce_methods = data.get(
                            "code_challenge_methods_supported", []) or []
                        break
        except Exception:
            continue

    # 2. Fallback: probe authorize / token paths directly
    #    Every probe is checked against the SPA baseline first; anything
    #    that matches is treated as a catch-all router hit, not an endpoint.
    if not ep.authorize_url:
        for p in OAUTH_AUTHORIZE_PATHS:
            url = urljoin(base_url, p)
            try:
                async with session.get(url, allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=6)) as r:
                    body = await r.text(errors="replace")
                    headers = dict(r.headers)
                    if _matches_spa(spa_sig, r.status, body, headers):
                        continue
                    if r.status in (200, 302, 400) and \
                            _looks_oauth_authorize(r.status, body, headers):
                        ep.authorize_url = url
                        break
            except Exception:
                continue

    if not ep.token_url:
        for p in OAUTH_TOKEN_PATHS:
            url = urljoin(base_url, p)
            try:
                async with session.post(url, allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=6)) as r:
                    body = await r.text(errors="replace")
                    headers = dict(r.headers)
                    if _matches_spa(spa_sig, r.status, body, headers):
                        continue
                    if r.status in (400, 401, 405) and \
                            _looks_oauth_token(r.status, body, headers):
                        ep.token_url = url
                        break
            except Exception:
                continue

    # 3. SAML metadata (already tight — requires specific XML markers, so
    #    the SPA-catch-all check would be redundant here, but we keep the
    #    body-content requirement to stay honest.)
    for p in SAML_PATHS:
        url = urljoin(base_url, p)
        try:
            async with session.get(url,
                timeout=aiohttp.ClientTimeout(total=6)) as r:
                if r.status == 200:
                    body = await r.text(errors="replace")
                    if "<EntityDescriptor" in body or "AssertionConsumerService" in body:
                        ep.saml_metadata_url = url
                        # Try to extract ACS from metadata
                        import re
                        m = re.search(r'Location="([^"]+)"[^>]+Binding="urn:oasis:names:tc:SAML:2\.0:bindings:HTTP-POST"', body)
                        if m:
                            ep.saml_acs_url = m.group(1)
                        break
        except Exception:
            continue

    return ep


# ---------------------------------------------------------------------------
# SPA-router false-positive protection
# ---------------------------------------------------------------------------

async def _spa_baseline(
    session: aiohttp.ClientSession, base_url: str,
) -> str | None:
    """Fetch a guaranteed-nonexistent path and record its signature.

    Two probes with independent random tokens; if both agree, we take
    that signature as the SPA catch-all fingerprint. If they don't
    agree, the target isn't a SPA (or has per-request noise the diff
    denoiser couldn't strip) and we treat SPA detection as unavailable.
    """
    sigs: list[str] = []
    for _ in range(2):
        rand = secrets.token_hex(10)
        url = urljoin(base_url, f"/wraith-nonexistent-{rand}")
        try:
            async with session.get(
                url, allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=6),
            ) as r:
                body = await r.text(errors="replace")
                sigs.append(response_signature(r.status, body, dict(r.headers)))
        except Exception:
            continue
    if len(sigs) < 2:
        return None
    return sigs[0] if sigs[0] == sigs[1] else None


def _matches_spa(
    spa_sig: str | None, status: int, body: str, headers: dict[str, str],
) -> bool:
    if not spa_sig:
        return False
    return response_signature(status, body, headers) == spa_sig


# ---------------------------------------------------------------------------
# OAuth content heuristics — endpoints must LOOK OAuth, not just return a
# permissive status code
# ---------------------------------------------------------------------------

_OAUTH_BODY_MARKERS = (
    "error=", "invalid_request", "invalid_client", "invalid_grant",
    "unauthorized_client", "unsupported_response_type",
    "missing parameter", "missing required parameter",
    "response_type", "client_id", "redirect_uri", "code_challenge",
    "authorization code", "authorize", "oauth", "openid",
    "access_denied", "id_token",
)


def _looks_oauth_authorize(
    status: int, body: str, headers: dict[str, str],
) -> bool:
    """Content-based confirmation for authorize endpoints. Skip anything
    that just returned generic HTML with no OAuth markers."""
    ct = (headers.get("Content-Type") or headers.get("content-type") or "").lower()
    if 302 <= status < 400:
        # OAuth redirect chain — expected on well-behaved auth servers
        location = headers.get("Location") or headers.get("location") or ""
        return any(m in location.lower() for m in
                    ("error=", "code=", "state=", "response_type", "redirect_uri",
                     "id_token", "login", "signin"))
    if "json" in ct or "xml" in ct:
        return True
    body_l = (body or "").lower()[:8192]
    return any(m in body_l for m in _OAUTH_BODY_MARKERS)


def _looks_oauth_token(
    status: int, body: str, headers: dict[str, str],
) -> bool:
    """Token endpoints must produce an OAuth-shaped error body on a bare
    request. A generic 400/401/405 with no OAuth markers is not the same
    endpoint."""
    ct = (headers.get("Content-Type") or headers.get("content-type") or "").lower()
    if status == 405:
        # Method Not Allowed on POST is a strong signal the endpoint expects
        # something specific; accept it as OAuth-ish only when the body
        # references OAuth or when the Allow header lists POST.
        allow = (headers.get("Allow") or headers.get("allow") or "").upper()
        if "POST" in allow:
            return True
    if "json" in ct:
        body_l = (body or "").lower()[:4096]
        return any(m in body_l for m in _OAUTH_BODY_MARKERS)
    body_l = (body or "").lower()[:4096]
    return any(m in body_l for m in _OAUTH_BODY_MARKERS)
