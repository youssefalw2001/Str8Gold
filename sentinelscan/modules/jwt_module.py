"""JWT deep analysis — decode + weakness classification.

Finds JWT-shaped strings in the harvested assets, decodes them without
verification (they are already public because they are shipped to the
browser), and classifies:

  * Algorithm ``none`` → CRITICAL, verification bypass primitive
  * Weak symmetric alg (HS256/HS384/HS512) if it looks like an API-signed
    long-lived token → HIGH, brute-forceable secret risk
  * Missing ``exp`` claim or absurdly-long expiry (> 1 year) → MEDIUM
  * Sensitive claims embedded (email, private, secret, api_key patterns
    inside payload keys) → HIGH
  * ``kid`` header with suspicious values (SQL, path traversal) → HIGH
"""
from __future__ import annotations

import base64
import json
import re
import time
from typing import Any

from ..findings import Finding, FindingBucket, Severity


_JWT_RE = re.compile(
    r"eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]*"
)

_SENSITIVE_CLAIM_KEYS = re.compile(
    r"(?i)^(?:password|passwd|secret|api_?key|private|priv|token|"
    r"credit_?card|ssn|mnemonic|seed|dob|birth|passport)$"
)

_KID_INJECTION = re.compile(
    r"(?:['\"];|--|\.\./|/etc/|\bunion\b|\bselect\b|\/dev\/null|"
    r"\bfile:\/\/)",
    re.IGNORECASE,
)


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _decode_jwt(token: str) -> tuple[dict, dict] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


def _classify_token(header: dict, payload: dict) -> list[tuple[Severity, str]]:
    notes: list[tuple[Severity, str]] = []
    alg = str(header.get("alg", "")).lower()

    if alg == "none":
        notes.append((Severity.CRITICAL,
                      "alg=none — signature verification bypass primitive"))
    elif alg in ("hs256", "hs384", "hs512"):
        # Shipped-to-client HS-signed token means the verification secret is
        # somewhere on the server, but the token being visible on the wire is
        # not by itself vulnerable. Flag only if it looks long-lived (session
        # cookies leaked to third-party JS are the actual risk).
        exp = payload.get("exp")
        iat = payload.get("iat")
        if isinstance(exp, (int, float)) and isinstance(iat, (int, float)):
            lifetime = exp - iat
            if lifetime > 365 * 24 * 3600:
                notes.append((Severity.HIGH,
                              f"HS{alg[2:]}-signed token with >1yr lifetime "
                              f"({int(lifetime // 86400)} days)"))
        elif not exp:
            notes.append((Severity.MEDIUM,
                          f"HS{alg[2:]}-signed token with no `exp` claim"))

    # kid injection surface
    kid = header.get("kid")
    if isinstance(kid, str) and _KID_INJECTION.search(kid):
        notes.append((Severity.HIGH,
                      f"kid header contains injection-shaped value: {kid[:80]}"))

    # Missing exp
    if "exp" not in payload:
        notes.append((Severity.MEDIUM,
                      "no `exp` claim — token has no expiry"))
    else:
        exp = payload.get("exp")
        if isinstance(exp, (int, float)):
            now = int(time.time())
            if exp - now > 365 * 24 * 3600 * 5:
                notes.append((Severity.MEDIUM,
                              f"exp is >5 years in the future ({exp})"))

    # Sensitive claim keys in payload
    sensitive = [k for k in payload.keys() if _SENSITIVE_CLAIM_KEYS.search(k)]
    if sensitive:
        notes.append((Severity.HIGH,
                      f"payload carries sensitive claims: {', '.join(sensitive[:5])}"))

    return notes


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    seen: set[str] = set()
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or "eyJ" not in content:
            continue
        for match in _JWT_RE.finditer(content):
            token = match.group(0)
            if token in seen:
                continue
            seen.add(token)

            decoded = _decode_jwt(token)
            if not decoded:
                continue
            header, payload = decoded

            notes = _classify_token(header, payload)
            # Always emit at least an INFO for a JWT-shaped string that
            # decodes cleanly — presence in a bundle is worth surfacing.
            if not notes:
                bucket.add(Finding(
                    module="jwt",
                    severity=Severity.LOW,
                    title="JWT embedded in client bundle",
                    target=asset_url,
                    detail=(
                        f"alg={header.get('alg')} typ={header.get('typ')} "
                        f"claim_keys={list(payload.keys())[:10]}"
                    ),
                    evidence=token[:120] + "…",
                    remediation=(
                        "Verify the token is not sensitive. If it is a "
                        "user session token, do not embed in HTML/JS at build "
                        "time."
                    ),
                ))
                continue

            top_severity = max(s for s, _ in notes)
            notes_rendered = "; ".join(n for _, n in notes)
            bucket.add(Finding(
                module="jwt",
                severity=top_severity,
                title=f"JWT weakness: {notes[0][1].split(' — ')[0]}",
                target=asset_url,
                detail=(
                    f"alg={header.get('alg')} typ={header.get('typ')} "
                    f"kid={header.get('kid')!r} — {notes_rendered}"
                ),
                evidence=token[:200] + ("…" if len(token) > 200 else ""),
                remediation=(
                    "Use asymmetric algorithms (RS256/ES256), always set an "
                    "`exp` claim, reject `alg=none` server-side, and never "
                    "embed a long-lived token in a client bundle."
                ),
            ))
