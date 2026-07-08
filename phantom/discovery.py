"""Discover OAuth/OIDC/SAML endpoints from a base URL.

Sources:
  - /.well-known/openid-configuration (OIDC discovery)
  - /.well-known/oauth-authorization-server (OAuth 2.0 metadata)
  - /oauth/authorize, /oauth2/authorize, /connect/authorize
  - /saml, /sso/saml, /saml2/metadata
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import aiohttp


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
    if not ep.authorize_url:
        for p in OAUTH_AUTHORIZE_PATHS:
            url = urljoin(base_url, p)
            try:
                async with session.get(url, allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=6)) as r:
                    if r.status in (200, 302, 400):
                        # 400 is expected for missing params — endpoint exists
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
                    if r.status in (400, 401, 405):
                        ep.token_url = url
                        break
            except Exception:
                continue

    # 3. SAML metadata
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
