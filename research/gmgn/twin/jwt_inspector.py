"""Offline JWT structural analyzer.

Reads a JWT string, splits header and payload, extracts claim keys and
lightweight value-shape descriptors, and compares the observed claim
set against a :class:`~production_calibration.LifecycleProfile`. The
signature bytes are checked for presence only; this module never
verifies the signature, never presents the token to any server, and
never emits raw claim values.

The intended workflow is:

1. capture a redacted JWT with :func:`har_importer.import_har`;
2. hand the token to :func:`analyze` to produce a structural map;
3. compare that map against ``observed_2026_07_profile`` to identify
   binding-coverage gaps (missing ``client_id`` / ``device_id`` /
   ``fingerprint`` / ``jti`` etc.);
4. use the gap list to score the session-persistence hypothesis class
   inside :mod:`high_value_assessment`.

Zero network traffic. Deterministic. Value fields are labeled with
their type/shape rather than their content -- a caller can pass a
production token to this module without leaking claim values into
report artifacts.
"""
from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from typing import Any, Mapping

from .production_calibration import LifecycleProfile


# Claim names typically used for identity binding in production access
# tokens. When missing, session-takeover impact usually increases because
# there is no server-side rebinding of the session to a device or client.
CLAIM_BINDING_KEYS = (
    "client_id",
    "device_id",
    "fingerprint",
    "jti",
    "app",
    "platform",
)


@dataclass(frozen=True)
class JwtAnalysis:
    algorithm: str
    type: str
    header_keys: tuple[str, ...]
    payload_keys: tuple[str, ...]
    ttl_seconds: int | None
    issued_at: int | None
    expires_at: int | None
    signature_present: bool
    algorithm_is_none: bool
    missing_binding_claims: tuple[str, ...]
    observed_binding_claims: tuple[str, ...]
    profile_compared: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "type": self.type,
            "header_keys": list(self.header_keys),
            "payload_keys": list(self.payload_keys),
            "ttl_seconds": self.ttl_seconds,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "signature_present": self.signature_present,
            "algorithm_is_none": self.algorithm_is_none,
            "missing_binding_claims": list(self.missing_binding_claims),
            "observed_binding_claims": list(self.observed_binding_claims),
            "profile_compared": self.profile_compared,
        }


class MalformedJWT(ValueError):
    """Raised when a token does not have three base64url segments."""


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except (binascii.Error, ValueError) as exc:
        raise MalformedJWT(f"segment is not valid base64url: {exc}") from exc


def split(token: str) -> tuple[Mapping[str, Any], Mapping[str, Any], bool]:
    """Return (header, payload, signature_present). Never verifies."""
    if not isinstance(token, str):
        raise MalformedJWT("token must be a string")
    parts = token.split(".")
    if len(parts) != 3:
        raise MalformedJWT(f"expected 3 segments, got {len(parts)}")
    header = json.loads(_b64url_decode(parts[0]))
    payload = json.loads(_b64url_decode(parts[1]))
    if not isinstance(header, Mapping) or not isinstance(payload, Mapping):
        raise MalformedJWT("header and payload must be JSON objects")
    signature_present = bool(parts[2].strip())
    return header, payload, signature_present


def analyze(token: str, profile: LifecycleProfile | None = None) -> JwtAnalysis:
    """Structural analysis of a JWT. Emits keys, TTL, and binding gaps."""
    header, payload, signature_present = split(token)

    algorithm = str(header.get("alg", "unknown"))
    algorithm_is_none = algorithm.lower() == "none"
    token_type = str(header.get("typ", "unknown"))

    iat_raw = payload.get("iat")
    exp_raw = payload.get("exp")
    issued_at = int(iat_raw) if isinstance(iat_raw, (int, float)) else None
    expires_at = int(exp_raw) if isinstance(exp_raw, (int, float)) else None
    ttl_seconds = (
        expires_at - issued_at
        if issued_at is not None and expires_at is not None
        else None
    )

    payload_keys_set = {str(key) for key in payload.keys()}
    observed = tuple(sorted(payload_keys_set & set(CLAIM_BINDING_KEYS)))
    missing = tuple(sorted(set(CLAIM_BINDING_KEYS) - payload_keys_set))

    return JwtAnalysis(
        algorithm=algorithm,
        type=token_type,
        header_keys=tuple(sorted(str(key) for key in header.keys())),
        payload_keys=tuple(sorted(payload_keys_set)),
        ttl_seconds=ttl_seconds,
        issued_at=issued_at,
        expires_at=expires_at,
        signature_present=signature_present,
        algorithm_is_none=algorithm_is_none,
        missing_binding_claims=missing,
        observed_binding_claims=observed,
        profile_compared=profile.name if profile is not None else None,
    )


def summarize(analysis: JwtAnalysis, profile: LifecycleProfile | None = None) -> dict[str, Any]:
    """Bundle the analysis with a human-readable observations block."""
    observations: list[str] = []
    if analysis.algorithm_is_none:
        observations.append(
            "Header advertises alg=none -- signature bypass class. Verify server "
            "rejects unsigned tokens against a controlled account before drawing "
            "any conclusion."
        )
    if not analysis.signature_present:
        observations.append(
            "Signature segment is empty. Same rule as above: only meaningful "
            "when a controlled server rejects it."
        )
    if analysis.ttl_seconds is not None and analysis.ttl_seconds > 3600:
        observations.append(
            f"Access TTL is {analysis.ttl_seconds} seconds (>1 hour); combined "
            "with weak binding this raises the session-takeover impact score."
        )
    if analysis.missing_binding_claims:
        observations.append(
            "Binding claims not present in payload: "
            f"{', '.join(analysis.missing_binding_claims)}. "
            "A captured token remains usable across those dimensions unless "
            "the server enforces binding out-of-band -- which the observed "
            "profile currently marks as hypothetical."
        )
    if profile is not None:
        profile_missing = tuple(
            claim for claim in analysis.missing_binding_claims
            if profile.rules.get(f"claim_{claim}_present", None) is not None
            and profile.rules[f"claim_{claim}_present"].value is True
        )
        if profile_missing:
            observations.append(
                "Profile records these claims as production-observed "
                f"but they are absent from this token: {', '.join(profile_missing)}. "
                "Either the token is stale, from a different issuer, or the "
                "profile needs recalibration."
            )
    return {
        "analysis": analysis.to_dict(),
        "observations": observations,
        "note": (
            "Structural output only. This module never presents the token to a "
            "server, never verifies the signature, and never emits raw claim "
            "values. Confirmation of any hypothesis raised here requires the "
            "attestation-gated harness."
        ),
    }
