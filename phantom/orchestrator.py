"""phantom orchestrator."""
from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlencode

import aiohttp

from commonkit.report import Finding, Report, Severity
from phantom.discovery import AuthEndpoints, discover
from phantom.oauth_attacks import (
    OAuthProbe, analyze_response, build_id_token_probes, build_pkce_probes,
    build_redirect_probes, build_state_probes,
)
from phantom.saml_attacks import build_unsigned_probe, build_xsw_variants

log = logging.getLogger("phantom.orchestrator")


async def run(
    session: aiohttp.ClientSession, base_url: str,
    *,
    client_id: str,
    redirect_uri: str,
    saml_signed_response_b64: str | None = None,
) -> Report:
    ep = await discover(session, base_url)
    report = Report(tool="phantom", target=base_url)
    report.stats["endpoints"] = {
        "authorize_url": ep.authorize_url,
        "token_url": ep.token_url,
        "issuer": ep.issuer,
        "jwks_uri": ep.jwks_uri,
        "saml_metadata_url": ep.saml_metadata_url,
        "supported_response_types": ep.supported_response_types,
        "supported_pkce_methods": ep.supported_pkce_methods,
    }

    # OIDC discovery hygiene checks
    if ep.oidc_config:
        _check_oidc_config(ep.oidc_config, report)

    # 1. redirect_uri bypasses
    if ep.authorize_url:
        redirect_probes = build_redirect_probes(
            ep.authorize_url, client_id, redirect_uri,
        )
        await _run_probes(session, redirect_probes, report)

    # 2. State parameter
    if ep.authorize_url:
        state_probes = build_state_probes(
            ep.authorize_url, client_id, redirect_uri,
        )
        await _run_probes(session, state_probes, report)

    # 3. PKCE
    if ep.authorize_url:
        pkce_probes = build_pkce_probes(
            ep.authorize_url, ep.token_url or "", client_id, redirect_uri,
            ep.supported_pkce_methods,
        )
        await _run_probes(session, pkce_probes, report)

    # 4. Token endpoint client auth
    if ep.token_url:
        token_probes = build_id_token_probes(ep.token_url, client_id)
        await _run_probes(session, token_probes, report)

    # 5. SAML XSW + unsigned
    if ep.saml_acs_url:
        variants = []
        if saml_signed_response_b64:
            variants.extend(build_xsw_variants(saml_signed_response_b64))
        variants.append(build_unsigned_probe())
        for v in variants:
            data = {"SAMLResponse": v.saml_response_b64}
            try:
                async with session.post(
                    ep.saml_acs_url, data=data, allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as r:
                    body = await r.text(errors="replace")
                    loc = r.headers.get("Location", "")
                    if _saml_looks_accepted(r.status, body, loc):
                        report.add(Finding(
                            tool="phantom", module="saml",
                            severity=Severity.CRITICAL, target=ep.saml_acs_url,
                            title=f"SAML {v.variant} accepted",
                            evidence={"variant": v.variant, "status": r.status,
                                      "body_prefix": body[:400], "location": loc[:200]},
                            remediation=("Validate SAML signatures with a "
                                          "canonicalization-aware verifier. Use "
                                          "python-saml or dedicated SAML lib; do "
                                          "not roll your own XML validation."),
                        ))
            except Exception as e:
                log.debug("SAML probe %s failed: %s", v.variant, e)
    return report


async def _run_probes(
    session: aiohttp.ClientSession, probes: list[OAuthProbe], report: Report,
) -> None:
    for p in probes:
        try:
            if p.method == "GET":
                async with session.get(
                    p.url, headers=p.headers,
                    allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=12),
                ) as r:
                    body = await r.text(errors="replace")
                    loc = r.headers.get("Location", "")
            else:
                async with session.post(
                    p.url, headers=p.headers, data=urlencode(p.data),
                    allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=12),
                ) as r:
                    body = await r.text(errors="replace")
                    loc = r.headers.get("Location", "")
        except Exception as e:
            log.debug("probe %s failed: %s", p.attack, e)
            continue

        is_vuln, note = analyze_response(p, r.status, body, loc)
        if is_vuln:
            sev = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
                   "MEDIUM": Severity.MEDIUM}.get(p.severity_hint, Severity.MEDIUM)
            report.add(Finding(
                tool="phantom",
                module=p.attack.split("_")[0],
                severity=sev,
                target=p.url,
                title=f"OAuth attack '{p.attack}' succeeded",
                evidence={
                    "note": note, "status": r.status,
                    "location": loc[:400], "body_prefix": body[:400],
                    "description": p.description,
                },
                reproduction=f"curl -k -{('X POST ' if p.method == 'POST' else '')} '{p.url}'",
                remediation=p.remediation,
            ))


def _check_oidc_config(config: dict, report: Report) -> None:
    """Static hygiene checks on the OIDC discovery document."""
    if "S256" not in (config.get("code_challenge_methods_supported") or []):
        report.add(Finding(
            tool="phantom", module="oidc_config",
            severity=Severity.HIGH,
            target=config.get("issuer", ""),
            title="OIDC provider does not advertise S256 PKCE support",
            evidence={"supported": config.get("code_challenge_methods_supported")},
            remediation="Publish and enforce S256 in code_challenge_methods_supported.",
        ))
    if "token" in (config.get("response_types_supported") or []) and \
       "code" in (config.get("response_types_supported") or []):
        report.add(Finding(
            tool="phantom", module="oidc_config",
            severity=Severity.MEDIUM,
            target=config.get("issuer", ""),
            title="Implicit flow ('token' response_type) still advertised",
            evidence={"response_types": config.get("response_types_supported")},
            remediation="Deprecate implicit flow; require authorization_code + PKCE.",
        ))
    if not config.get("jwks_uri"):
        report.add(Finding(
            tool="phantom", module="oidc_config",
            severity=Severity.HIGH, target=config.get("issuer", ""),
            title="OIDC provider missing jwks_uri",
            remediation="Publish jwks_uri so clients can verify id_token signatures.",
        ))


def _saml_looks_accepted(status: int, body: str, location: str) -> bool:
    if 300 <= status < 400:
        # Redirect to a session-typed URL (dashboard, home, app) suggests acceptance
        return not any(k in location.lower() for k in
                         ("error", "denied", "failed", "invalid"))
    if status == 200:
        body_l = body.lower()[:2000]
        if any(k in body_l for k in ("welcome", "dashboard", "logged in", "authenticated")):
            return True
    return False
