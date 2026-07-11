"""Production-calibration profiles for the offline GMGN lifecycle twin.

This module keeps observed production facts separate from hypothetical security
requirements. It models client, device, fingerprint, and JWT-ID bindings and
allows lifecycle TTLs to be calibrated from redacted production captures.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .confidence import Confidence, EvidenceValue


@dataclass(frozen=True)
class IdentityContext:
    user_id: str
    client_id: str = ""
    device_id: str = ""
    fingerprint: str = ""
    jti: str = ""
    app: str = ""
    platform: str = ""


@dataclass(frozen=True)
class BindingPolicy:
    bind_user: bool = True
    bind_client: bool = False
    bind_device: bool = False
    bind_fingerprint: bool = False
    bind_jti: bool = False
    bind_app: bool = False
    bind_platform: bool = False


@dataclass(frozen=True)
class LifecycleProfile:
    name: str
    access_ttl_seconds: EvidenceValue
    refresh_ttl_seconds: EvidenceValue
    nonce_ttl_seconds: EvidenceValue
    ticket_ttl_seconds: EvidenceValue
    binding_policy: BindingPolicy
    rules: dict[str, EvidenceValue] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "access_ttl_seconds": self.access_ttl_seconds.to_dict(),
            "refresh_ttl_seconds": self.refresh_ttl_seconds.to_dict(),
            "nonce_ttl_seconds": self.nonce_ttl_seconds.to_dict(),
            "ticket_ttl_seconds": self.ticket_ttl_seconds.to_dict(),
            "binding_policy": self.binding_policy.__dict__.copy(),
            "rules": {k: v.to_dict() for k, v in sorted(self.rules.items())},
        }


def observed_2026_07_profile() -> LifecycleProfile:
    """Profile calibrated only from the redacted July 2026 repository capture.

    Access-token TTL and claim presence are production-observed. Refresh,
    nonce, ticket, and revocation rules remain hypothetical until captured.
    """
    return LifecycleProfile(
        name="gmgn-observed-2026-07",
        access_ttl_seconds=EvidenceValue(
            1800,
            Confidence.OBSERVED_PRODUCTION,
            "findings/gmgn_confirm_results.json",
            "Observed exp-iat in a redacted access JWT.",
        ),
        refresh_ttl_seconds=EvidenceValue(
            30 * 86400,
            Confidence.HYPOTHETICAL,
            "offline-default",
            "No controlled production refresh lifetime capture available.",
        ),
        nonce_ttl_seconds=EvidenceValue(
            120,
            Confidence.HYPOTHETICAL,
            "offline-default",
            "No controlled production nonce-expiry capture available.",
        ),
        ticket_ttl_seconds=EvidenceValue(
            120,
            Confidence.HYPOTHETICAL,
            "offline-default",
            "No controlled production txn_id-expiry capture available.",
        ),
        binding_policy=BindingPolicy(
            bind_user=True,
            bind_client=False,
            bind_device=False,
            bind_fingerprint=False,
            bind_jti=False,
            bind_app=False,
            bind_platform=False,
        ),
        rules={
            "claim_user_id_present": EvidenceValue(True, Confidence.OBSERVED_PRODUCTION, "redacted-jwt"),
            "claim_client_id_present": EvidenceValue(True, Confidence.OBSERVED_PRODUCTION, "redacted-jwt"),
            "claim_device_id_present": EvidenceValue(True, Confidence.OBSERVED_PRODUCTION, "redacted-jwt"),
            "claim_fingerprint_present": EvidenceValue(True, Confidence.OBSERVED_PRODUCTION, "redacted-jwt"),
            "claim_jti_present": EvidenceValue(True, Confidence.OBSERVED_PRODUCTION, "redacted-jwt"),
            "claim_app_present": EvidenceValue(True, Confidence.OBSERVED_PRODUCTION, "redacted-jwt"),
            "claim_platform_present": EvidenceValue(True, Confidence.OBSERVED_PRODUCTION, "redacted-jwt"),
            "server_binds_client_id": EvidenceValue(False, Confidence.HYPOTHETICAL, "not-yet-observed"),
            "server_binds_device_id": EvidenceValue(False, Confidence.HYPOTHETICAL, "not-yet-observed"),
            "server_binds_fingerprint": EvidenceValue(False, Confidence.HYPOTHETICAL, "not-yet-observed"),
            "refresh_rotates": EvidenceValue(False, Confidence.OBSERVED_PRODUCTION, "live-test-2026-07-11: 3 successive calls, 3 different jti, same refresh token"),
            "logout_revokes_family": EvidenceValue(False, Confidence.HYPOTHETICAL, "not-yet-observed"),
        },
    )


def context_matches(expected: IdentityContext, presented: IdentityContext, policy: BindingPolicy) -> bool:
    checks = []
    if policy.bind_user:
        checks.append(expected.user_id == presented.user_id)
    if policy.bind_client:
        checks.append(bool(expected.client_id) and expected.client_id == presented.client_id)
    if policy.bind_device:
        checks.append(bool(expected.device_id) and expected.device_id == presented.device_id)
    if policy.bind_fingerprint:
        checks.append(bool(expected.fingerprint) and expected.fingerprint == presented.fingerprint)
    if policy.bind_jti:
        checks.append(bool(expected.jti) and expected.jti == presented.jti)
    if policy.bind_app:
        checks.append(bool(expected.app) and expected.app == presented.app)
    if policy.bind_platform:
        checks.append(bool(expected.platform) and expected.platform == presented.platform)
    return all(checks)


def binding_differences(expected: IdentityContext, presented: IdentityContext) -> list[str]:
    fields = ("user_id", "client_id", "device_id", "fingerprint", "jti", "app", "platform")
    return [field for field in fields if getattr(expected, field) != getattr(presented, field)]
