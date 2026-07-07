"""DNS posture — SPF/DMARC, CAA, subdomain takeover indicators."""
from __future__ import annotations

import asyncio
from urllib.parse import urlparse

import dns.asyncresolver
import dns.exception
import dns.resolver

from ..config import TAKEOVER_FINGERPRINTS
from ..findings import Finding, FindingBucket, Severity


async def _query(name: str, rrtype: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5.0
    resolver.timeout = 3.0
    try:
        answer = await resolver.resolve(name, rrtype)
        return [rr.to_text().strip('"') for rr in answer]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:
        return []


def _registrable_root(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


async def run(target: str, bucket: FindingBucket) -> None:
    host = urlparse(target).hostname
    if not host:
        return
    root = _registrable_root(host)

    txt, dmarc, caa = await asyncio.gather(
        _query(root, "TXT"),
        _query(f"_dmarc.{root}", "TXT"),
        _query(root, "CAA"),
    )

    has_spf = any("v=spf1" in t.lower() for t in txt)
    has_dmarc = any("v=dmarc1" in t.lower() for t in dmarc)

    if not has_spf:
        bucket.add(Finding(
            module="dns.email",
            severity=Severity.MEDIUM,
            title="Missing SPF record",
            target=target,
            detail=f"No SPF TXT record on {root}. Domain is a spoofing surface for phishing campaigns.",
            remediation="Publish `v=spf1 -all` (or with explicit senders) on the apex domain.",
        ))
    if not has_dmarc:
        bucket.add(Finding(
            module="dns.email",
            severity=Severity.MEDIUM,
            title="Missing DMARC record",
            target=target,
            detail=f"No DMARC record at _dmarc.{root}.",
            remediation="Publish `v=DMARC1; p=reject; rua=mailto:dmarc@your.domain`.",
        ))
    if not caa:
        bucket.add(Finding(
            module="dns.tls",
            severity=Severity.LOW,
            title="Missing CAA record",
            target=target,
            detail=f"No CAA record on {root}. Any CA can issue certificates for this domain.",
            remediation="Publish CAA restricting issuance to your CA(s), e.g. letsencrypt.org.",
        ))

    # Subdomain takeover via CNAME on the target hostname
    cnames = await _query(host, "CNAME")
    for cname in cnames:
        cname_target = cname.rstrip(".").lower()
        for needle, service in TAKEOVER_FINGERPRINTS.items():
            if needle in cname_target:
                a_records = await _query(host, "A")
                sev = Severity.MEDIUM if a_records else Severity.HIGH
                bucket.add(Finding(
                    module="dns.takeover",
                    severity=sev,
                    title=f"Potential subdomain takeover vector via {service}",
                    target=target,
                    detail=(
                        f"{host} CNAMEs to {cname_target} ({service}). If the "
                        "underlying resource is deleted or unclaimed, an attacker can "
                        "claim it and serve content on your subdomain."
                    ),
                    evidence=cname,
                    remediation=(
                        f"Confirm the {service} resource is claimed and active; "
                        "otherwise remove the dangling CNAME."
                    ),
                ))
                break
