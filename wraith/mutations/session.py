"""Session token / cookie attacks: entropy analysis, sequential ID
detection, cookie flag audit, session fixation, refresh rotation.

Different shape from JWT mutations — these operate on the cookie set
returned by the server rather than manipulating a token payload.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

from commonkit.report import Finding, Severity


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def chi_squared_uniformity(s: str) -> float:
    """Rough chi-squared statistic. Lower = more uniform. High values on
    small strings mean nothing; only meaningful for tokens >= 20 chars."""
    if len(s) < 20:
        return 0.0
    counts = Counter(s)
    n = len(counts)
    if n == 0:
        return 0.0
    expected = len(s) / n
    return sum((c - expected) ** 2 / expected for c in counts.values())


def looks_sequential(tokens: list[str]) -> bool:
    """Detect if a list of tokens shows arithmetic progression (weak PRNG
    or counter-based IDs). Compare adjacent tokens as base-16/base-36
    integers where possible."""
    if len(tokens) < 3:
        return False
    for base in (16, 36):
        try:
            nums = [int(t, base) for t in tokens[:5]]
        except ValueError:
            continue
        diffs = [nums[i + 1] - nums[i] for i in range(len(nums) - 1)]
        if len(set(diffs)) == 1 and diffs[0] != 0:
            return True
    return False


@dataclass
class CookieInspection:
    name: str
    value: str
    http_only: bool
    secure: bool
    same_site: str | None
    path: str
    domain: str | None
    max_age: int | None
    entropy: float
    length: int


_COOKIE_ATTR = re.compile(r"([A-Za-z][A-Za-z0-9\-]*)\s*(?:=\s*(.*?))?\s*(?:;|$)")


def parse_set_cookie(header_value: str) -> CookieInspection | None:
    matches = _COOKIE_ATTR.findall(header_value)
    if not matches:
        return None
    name, value = matches[0]
    attrs = {k.lower(): v for k, v in matches[1:]}
    return CookieInspection(
        name=name.strip(),
        value=value.strip(),
        http_only="httponly" in attrs,
        secure="secure" in attrs,
        same_site=attrs.get("samesite") or None,
        path=attrs.get("path", "/"),
        domain=attrs.get("domain"),
        max_age=int(attrs["max-age"]) if attrs.get("max-age", "").isdigit() else None,
        entropy=shannon_entropy(value.strip()),
        length=len(value.strip()),
    )


def audit_cookie(insp: CookieInspection) -> list[Finding]:
    """Return findings about a cookie's flags and value strength."""
    findings: list[Finding] = []
    # Flag audit
    if not insp.http_only and _looks_like_session(insp.name):
        findings.append(Finding(
            tool="wraith", module="session", severity=Severity.HIGH,
            target=insp.name,
            title=f"Session cookie '{insp.name}' missing HttpOnly flag",
            evidence={"cookie": insp.name},
            remediation="Set HttpOnly on all session cookies to block XSS-driven theft.",
        ))
    if not insp.secure and _looks_like_session(insp.name):
        findings.append(Finding(
            tool="wraith", module="session", severity=Severity.HIGH,
            target=insp.name,
            title=f"Session cookie '{insp.name}' missing Secure flag",
            evidence={"cookie": insp.name},
            remediation="Set Secure to prevent transmission over unencrypted connections.",
        ))
    if not insp.same_site and _looks_like_session(insp.name):
        findings.append(Finding(
            tool="wraith", module="session", severity=Severity.MEDIUM,
            target=insp.name,
            title=f"Session cookie '{insp.name}' missing SameSite attribute",
            evidence={"cookie": insp.name},
            remediation="Set SameSite=Lax or Strict to mitigate CSRF.",
        ))
    if insp.domain and insp.domain.startswith("."):
        findings.append(Finding(
            tool="wraith", module="session", severity=Severity.MEDIUM,
            target=insp.name,
            title=f"Cookie '{insp.name}' scoped to parent domain {insp.domain}",
            evidence={"domain": insp.domain},
            remediation="Scope cookies to the specific subdomain that needs them.",
        ))
    # Entropy
    if insp.entropy < 3.5 and insp.length >= 8 and _looks_like_session(insp.name):
        findings.append(Finding(
            tool="wraith", module="session", severity=Severity.HIGH,
            target=insp.name,
            title=f"Low-entropy session token ({insp.entropy:.2f} bits/char)",
            evidence={"entropy": insp.entropy, "length": insp.length,
                      "sample": insp.value[:20]},
            remediation="Use a cryptographic RNG for session tokens (min 128 bits of entropy).",
        ))
    return findings


def _looks_like_session(name: str) -> bool:
    n = name.lower()
    return any(k in n for k in (
        "session", "sess", "auth", "token", "sid", "jsessionid", "phpsessid",
        "connect.sid", "asp.net_sessionid",
    ))


def compare_refresh_rotation(before: str, after: str) -> Finding | None:
    """Given the same session token before and after a refresh call, report
    if the token is unchanged (broken rotation)."""
    if before and after and before == after:
        return Finding(
            tool="wraith", module="session", severity=Severity.HIGH,
            target="refresh_flow",
            title="Refresh token / session token not rotated after refresh",
            evidence={"unchanged_prefix": before[:20]},
            remediation="Rotate refresh tokens on every use; treat old refresh tokens as invalid.",
        )
    return None
