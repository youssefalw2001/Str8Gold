"""Parameter cloaking / HTTP parameter pollution.

Frontends and backends disagree about which value to trust when the same
parameter appears multiple times or with unusual encoding. This module
generates variants and reports the ones that produce a response
divergence signal.

Techniques tested:
  - Duplicate query param: ?p=safe&p=malicious   (order matters)
  - Duplicate at start:    ?p=malicious&p=safe
  - Array notation:        ?p[]=safe             (some backends split)
  - Null byte:             ?p=safe%00malicious
  - Semicolon separator:   ?p=safe;p=malicious
  - Tab separator:         ?p=safe%09p=malicious
  - Newline in value:      ?p=safe%0amalicious
  - Comma-list variant:    ?p=safe,malicious
  - Case toggle key:       ?p=safe&P=malicious   (case-sensitive parsers)
  - Unicode overlong:      ?p=safe&p%00=malicious
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse, urlunparse, parse_qsl

import aiohttp

from commonkit.diff import diff, response_signature
from commonkit.report import Finding, Severity

log = logging.getLogger("hydra.param_cloak")


@dataclass
class CloakVariant:
    label: str
    query: str
    description: str


def _variants_for_param(name: str, safe_value: str, marker: str) -> list[CloakVariant]:
    n = name
    s = safe_value
    m = marker
    return [
        CloakVariant(f"duplicate_{n}_end", f"{n}={s}&{n}={m}",
            f"Same key twice, marker in the SECOND occurrence"),
        CloakVariant(f"duplicate_{n}_start", f"{n}={m}&{n}={s}",
            f"Same key twice, marker in the FIRST occurrence"),
        CloakVariant(f"array_notation_{n}", f"{n}[]={s}&{n}[]={m}",
            f"PHP-style array notation, some backends split on []"),
        CloakVariant(f"nullbyte_{n}", f"{n}={s}%00{m}",
            f"Null byte in value, splits some backend parsers"),
        CloakVariant(f"semicolon_{n}", f"{n}={s};{n}={m}",
            f"Semicolon as sub-parameter separator (Apache legacy)"),
        CloakVariant(f"tab_split_{n}", f"{n}={s}%09{n}={m}",
            f"Tab character in value"),
        CloakVariant(f"newline_{n}", f"{n}={s}%0a{n}={m}",
            f"Newline in value, may split header-parsing backends"),
        CloakVariant(f"comma_list_{n}", f"{n}={s},{m}",
            f"Comma-separated list variant"),
        CloakVariant(f"case_toggle_{n}", f"{n}={s}&{n.upper()}={m}",
            f"Case toggle on key (case-sensitive parsers only)"),
        CloakVariant(f"key_nullbyte_{n}", f"{n}={s}&{n}%00={m}",
            f"Null byte in the KEY of the second occurrence"),
    ]


async def _fetch_body(
    session: aiohttp.ClientSession, url: str, timeout: float = 12.0,
) -> tuple[int, str, dict[str, str]] | None:
    try:
        async with session.get(url, allow_redirects=False,
                                 timeout=aiohttp.ClientTimeout(total=timeout)) as r:
            body = await r.text(errors="replace")
            return r.status, body, dict(r.headers)
    except Exception as e:
        log.debug("fetch %s failed: %s", url, e)
        return None


async def probe_url(
    session: aiohttp.ClientSession, url: str,
    *, marker: str = "hydraMARKER123",
) -> list[Finding]:
    parsed = urlparse(url)
    params = parse_qsl(parsed.query, keep_blank_values=True)
    if not params:
        return []

    findings: list[Finding] = []

    for param_name, safe_value in params:
        # Baseline: original URL as-is
        base = await _fetch_body(session, url)
        if base is None:
            continue
        base_sig = response_signature(base[0], base[1], base[2])
        base_len = len(base[1])

        variants = _variants_for_param(param_name, safe_value, marker)
        for v in variants:
            probe_url_v = urlunparse(parsed._replace(query=v.query))
            resp = await _fetch_body(session, probe_url_v)
            if resp is None:
                continue
            resp_sig = response_signature(resp[0], resp[1], resp[2])

            # Two signals of interest:
            #   (a) The marker value appears in the response body
            #   (b) The response signature differs materially from baseline
            marker_reflected = marker in resp[1]
            sig_diverged = resp_sig != base_sig and abs(len(resp[1]) - base_len) > 32

            if marker_reflected:
                findings.append(Finding(
                    tool="hydra", module="param_cloak",
                    severity=Severity.HIGH, target=url,
                    title=(f"Parameter cloaking accepted: '{v.label}' "
                           f"reflected untrusted value into response"),
                    evidence={
                        "param": param_name,
                        "variant": v.label,
                        "description": v.description,
                        "query": v.query,
                        "marker": marker,
                        "reflected_in_body": True,
                        "status_baseline": base[0],
                        "status_variant": resp[0],
                    },
                    reproduction=f"curl -sk '{probe_url_v}'",
                    remediation=(
                        "Normalize parameters at the edge (single well-known "
                        "encoding + first-occurrence-wins) before they hit any "
                        "authorization or business-logic code. Ambiguous parsing "
                        "between the WAF/proxy and the app is where these bugs live."
                    ),
                ))
            elif sig_diverged and 200 <= resp[0] < 500:
                findings.append(Finding(
                    tool="hydra", module="param_cloak",
                    severity=Severity.MEDIUM, target=url,
                    title=(f"Parameter parsing divergence via '{v.label}'"),
                    evidence={
                        "param": param_name,
                        "variant": v.label,
                        "description": v.description,
                        "query": v.query,
                        "baseline_sig": base_sig,
                        "variant_sig": resp_sig,
                        "status_baseline": base[0],
                        "status_variant": resp[0],
                        "size_delta": len(resp[1]) - base_len,
                    },
                    reproduction=f"curl -sk '{probe_url_v}'",
                    remediation=(
                        "Response body changed materially when the parameter "
                        "was duplicated / obfuscated. Confirm which layer is "
                        "using the untrusted value, then enforce single-value "
                        "parsing at the edge."
                    ),
                ))
    return findings
