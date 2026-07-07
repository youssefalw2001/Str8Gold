"""Transport-layer analysis: TLS posture, security headers, CORS."""
from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.backends import default_backend

from ..config import (
    CSP_DANGEROUS_TOKENS,
    CSP_REQUIRED_DIRECTIVES,
    REQUIRED_SECURITY_HEADERS,
)
from ..findings import Finding, FindingBucket, Severity
from ..http_client import fetch


async def _fetch_cert(host: str, port: int = 443, timeout: float = 8.0) -> bytes | None:
    loop = asyncio.get_running_loop()

    def _blocking() -> bytes | None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    return ssock.getpeercert(binary_form=True)
        except (OSError, ssl.SSLError):
            return None

    return await loop.run_in_executor(None, _blocking)


async def _probe_tls_versions(
    host: str, port: int = 443, timeout: float = 5.0,
) -> dict[str, bool]:
    versions = {
        "TLSv1": ssl.TLSVersion.TLSv1,
        "TLSv1.1": ssl.TLSVersion.TLSv1_1,
        "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    }
    loop = asyncio.get_running_loop()

    def _try(version: ssl.TLSVersion) -> bool:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = version
            ctx.maximum_version = version
            ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        except (ssl.SSLError, ValueError):
            return False
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    return True
        except (OSError, ssl.SSLError):
            return False

    results: dict[str, bool] = {}
    for name, v in versions.items():
        results[name] = await loop.run_in_executor(None, _try, v)
    return results


def _analyze_cert(der: bytes, target: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        cert = x509.load_der_x509_certificate(der, default_backend())
    except Exception:
        return findings

    now = datetime.now(timezone.utc)
    try:
        not_after = cert.not_valid_after_utc
    except AttributeError:  # cryptography < 42
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    days_left = (not_after - now).days

    if days_left < 0:
        findings.append(Finding(
            module="transport.tls",
            severity=Severity.CRITICAL,
            title="TLS certificate expired",
            target=target,
            detail=f"Certificate expired {abs(days_left)} days ago (not_after={not_after.isoformat()}).",
            remediation="Renew the certificate immediately and verify ACME automation.",
        ))
    elif days_left < 14:
        findings.append(Finding(
            module="transport.tls",
            severity=Severity.HIGH,
            title="TLS certificate expiring soon",
            target=target,
            detail=f"Certificate expires in {days_left} days.",
            remediation="Renew now and verify auto-renewal (certbot / ACME).",
        ))
    elif days_left < 30:
        findings.append(Finding(
            module="transport.tls",
            severity=Severity.MEDIUM,
            title="TLS certificate expires within 30 days",
            target=target,
            detail=f"Certificate expires in {days_left} days.",
        ))

    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
        if sig_hash in ("md5", "sha1"):
            findings.append(Finding(
                module="transport.tls",
                severity=Severity.HIGH,
                title=f"Weak certificate signature algorithm: {sig_hash}",
                target=target,
                detail="MD5/SHA1 signed certificates are deprecated and rejected by modern browsers.",
                remediation="Reissue the certificate with SHA-256 or stronger.",
            ))
    except Exception:
        pass

    return findings


def _analyze_headers(headers: dict[str, str], target: str) -> list[Finding]:
    findings: list[Finding] = []
    lowered = {k.lower(): v for k, v in headers.items()}

    for header, expected in REQUIRED_SECURITY_HEADERS.items():
        if header not in lowered:
            severity = (
                Severity.HIGH
                if header in ("content-security-policy", "strict-transport-security")
                else Severity.MEDIUM
            )
            findings.append(Finding(
                module="transport.headers",
                severity=severity,
                title=f"Missing security header: {header}",
                target=target,
                detail=f"Expected: {expected}.",
                remediation=f"Configure the origin/CDN to emit `{header}` on every response.",
            ))

    hsts = lowered.get("strict-transport-security", "")
    if hsts:
        if "max-age=" in hsts.lower():
            try:
                max_age = int(
                    hsts.lower().split("max-age=")[1].split(";")[0].split(",")[0].strip()
                )
                if max_age < 15552000:
                    findings.append(Finding(
                        module="transport.headers",
                        severity=Severity.MEDIUM,
                        title="HSTS max-age below recommended threshold",
                        target=target,
                        detail=f"max-age={max_age}; preload eligibility needs >= 15552000 (6 months).",
                    ))
            except (ValueError, IndexError):
                pass
        if "includesubdomains" not in hsts.lower():
            findings.append(Finding(
                module="transport.headers",
                severity=Severity.LOW,
                title="HSTS missing includeSubDomains",
                target=target,
                detail="Preload requires the includeSubDomains directive.",
            ))

    csp = lowered.get("content-security-policy", "")
    if csp:
        low = csp.lower()
        for token in CSP_DANGEROUS_TOKENS:
            if token in low:
                sev = (
                    Severity.HIGH
                    if token in ("'unsafe-inline'", "'unsafe-eval'")
                    else Severity.MEDIUM
                )
                findings.append(Finding(
                    module="transport.headers",
                    severity=sev,
                    title=f"CSP contains dangerous token: {token}",
                    target=target,
                    detail=f"CSP allows {token}, weakening XSS protection.",
                    evidence=csp[:400],
                    remediation=(
                        "Tighten CSP: remove unsafe-* tokens; use nonces or hashes "
                        "for inline scripts."
                    ),
                ))
        for directive in CSP_REQUIRED_DIRECTIVES:
            if directive not in low:
                findings.append(Finding(
                    module="transport.headers",
                    severity=Severity.LOW,
                    title=f"CSP missing directive: {directive}",
                    target=target,
                    detail=f"Directive `{directive}` is not defined in the policy.",
                ))

    for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if h in lowered:
            findings.append(Finding(
                module="transport.headers",
                severity=Severity.LOW,
                title=f"Version disclosure via {h}",
                target=target,
                detail=f"{h}: {lowered[h]}",
                remediation=f"Strip the `{h}` header at the CDN/reverse-proxy layer.",
            ))

    return findings


async def _check_cors(session, target: str) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(target)
    scheme_host = f"{parsed.scheme}://{parsed.netloc}"
    origins_to_probe = (
        "https://evil.example",
        "null",
        scheme_host.replace("://", "://evil."),
    )
    for origin in origins_to_probe:
        result = await fetch(
            session, target, method="GET",
            headers={"Origin": origin},
        )
        if not result:
            continue
        _status, headers, _, _ = result
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower()
        if acao == "*" and acac == "true":
            findings.append(Finding(
                module="transport.cors",
                severity=Severity.CRITICAL,
                title="CORS: wildcard origin combined with credentials",
                target=target,
                detail="ACAO=* with ACAC=true is invalid per spec and typically exploitable.",
                evidence=f"ACAO={acao} ACAC={acac} probe={origin}",
                remediation="Set ACAO to an explicit allowlist; never wildcard with credentials.",
            ))
        elif acao == origin and origin != scheme_host:
            findings.append(Finding(
                module="transport.cors",
                severity=Severity.HIGH,
                title="CORS: reflects arbitrary Origin header",
                target=target,
                detail=f"ACAO reflects hostile origin `{origin}`.",
                evidence=f"ACAO={acao}",
                remediation="Validate Origin against an allowlist before echoing to ACAO.",
            ))
        elif acao == "null" and origin == "null":
            findings.append(Finding(
                module="transport.cors",
                severity=Severity.HIGH,
                title="CORS: null origin allowed",
                target=target,
                detail="Sandboxed iframes and file:// contexts can spoof `null` origin.",
                remediation="Never allow the literal `null` origin.",
            ))
    return findings


async def run(target: str, session, bucket: FindingBucket) -> None:
    parsed = urlparse(target)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return

    if parsed.scheme == "https":
        der = await _fetch_cert(host, port)
        if der:
            bucket.extend(_analyze_cert(der, target))
        else:
            bucket.add(Finding(
                module="transport.tls",
                severity=Severity.HIGH,
                title="Unable to establish TLS session",
                target=target,
                detail=f"No TLS handshake completed against {host}:{port}.",
            ))
        versions = await _probe_tls_versions(host, port)
        for v in ("TLSv1", "TLSv1.1"):
            if versions.get(v):
                bucket.add(Finding(
                    module="transport.tls",
                    severity=Severity.HIGH,
                    title=f"Deprecated protocol supported: {v}",
                    target=target,
                    detail=f"{v} negotiation succeeded — protocol is deprecated (RFC 8996).",
                    remediation="Restrict to TLS 1.2+ (TLS 1.3 preferred).",
                    references=("https://datatracker.ietf.org/doc/html/rfc8996",),
                ))

    result = await fetch(session, target, method="GET")
    if result:
        _status, headers, _, _ = result
        bucket.extend(_analyze_headers(headers, target))

    if parsed.scheme == "https":
        http_url = "http://" + parsed.netloc + (parsed.path or "/")
        http_result = await fetch(session, http_url, allow_redirects=False)
        if http_result:
            status, headers, _, _ = http_result
            loc = headers.get("location", "").lower()
            if not (300 <= status < 400 and loc.startswith("https://")):
                bucket.add(Finding(
                    module="transport.tls",
                    severity=Severity.MEDIUM,
                    title="HTTP endpoint does not redirect to HTTPS",
                    target=target,
                    detail=f"HTTP request to {http_url} returned {status} (Location={loc or 'none'}).",
                    remediation="Force HTTPS via 301 redirect for all HTTP endpoints.",
                ))

    bucket.extend(await _check_cors(session, target))
