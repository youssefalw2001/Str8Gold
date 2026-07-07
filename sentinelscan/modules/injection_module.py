"""Non-destructive injection probes — XSS reflection, open redirect."""
from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ..findings import Finding, FindingBucket, Severity
from ..http_client import fetch


_XSS_PAYLOAD = "sntlxss<img/src/onerror=alert(1)>"
_REDIR_PAYLOADS = ("//evil.example/", "https://evil.example/", "/\\evil.example/")


def _mutate_query(url: str, key: str, value: str) -> str:
    parsed = urlparse(url)
    qs = dict(parse_qsl(parsed.query, keep_blank_values=True))
    qs[key] = value
    return urlunparse(parsed._replace(query=urlencode(qs)))



async def run(target: str, session, bucket: FindingBucket, assets: dict) -> None:
    parsed = urlparse(target)
    qs = dict(parse_qsl(parsed.query, keep_blank_values=True))
    if not qs:
        return  # nothing to probe safely without expanding scope

    for key in qs:
        # XSS reflection probe
        probe_url = _mutate_query(target, key, _XSS_PAYLOAD)
        result = await fetch(session, probe_url)
        if result:
            _status, headers, body, _ = result
            if _XSS_PAYLOAD.encode() in body:
                ctype = headers.get("content-type", "")
                severity = Severity.HIGH if "text/html" in ctype else Severity.MEDIUM
                bucket.add(Finding(
                    module="injection.xss",
                    severity=severity,
                    title="Reflected XSS candidate",
                    target=probe_url,
                    detail=(
                        f"Query parameter `{key}` reflects the payload verbatim. "
                        "Confirm HTML context and encoding before classifying exploitable."
                    ),
                    evidence=_XSS_PAYLOAD,
                    remediation=(
                        "Context-appropriate output encoding + strict CSP + validate "
                        "parameters against an allowlist."
                    ),
                ))


        # Open redirect probe
        for payload in _REDIR_PAYLOADS:
            probe = _mutate_query(target, key, payload)
            r = await fetch(session, probe, allow_redirects=False)
            if not r:
                continue
            status, headers, _, _ = r
            loc = headers.get("location", "")
            if 300 <= status < 400 and "evil.example" in loc:
                bucket.add(Finding(
                    module="injection.redirect",
                    severity=Severity.MEDIUM,
                    title=f"Open redirect via `{key}`",
                    target=probe,
                    detail=f"Redirect to arbitrary host through parameter `{key}`.",
                    evidence=f"Location: {loc}",
                    remediation=(
                        "Validate redirect targets against an allowlist of paths/hosts; "
                        "reject any absolute URL that does not resolve to the origin."
                    ),
                ))
                break
