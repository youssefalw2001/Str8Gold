"""Offline lifecycle simulator for GMGN-style wallet verification and sessions.

This module models nonce issuance, signature verification, transaction tickets,
access/refresh sessions, logout, rotation, expiry, chain/purpose binding, and
single-use enforcement. It never sends network traffic and stores no real
credentials.

When constructed with a :class:`~production_calibration.LifecycleProfile`, the
simulator's TTL defaults, identity-binding checks, and refresh/logout semantics
are calibrated from observed production evidence. Existing callers that pass
no profile keep the abstract-hardened defaults and stay backward compatible.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .production_calibration import (
    BindingPolicy,
    IdentityContext,
    LifecycleProfile,
    context_matches,
)


class LifecyclePolicy(str, Enum):
    HARDENED = "hardened"
    NONCE_REPLAY = "nonce_replay"
    SIGNATURE_SUBSTITUTION = "signature_substitution"
    TXN_WALLET_SUBSTITUTION = "txn_wallet_substitution"
    TXN_CHAIN_CONFUSION = "txn_chain_confusion"
    TXN_PURPOSE_CONFUSION = "txn_purpose_confusion"
    TXN_REPLAY = "txn_replay"
    REFRESH_REUSE = "refresh_reuse"
    LOGOUT_NOT_REVOKING = "logout_not_revoking"
    ACCESS_SURVIVES_ROTATION = "access_survives_rotation"


@dataclass
class NonceRecord:
    nonce_id: str
    user_id: str
    wallet: str
    chain: str
    purpose: str
    issued_at: int
    expires_at: int
    consumed: bool = False


@dataclass
class VerificationTicket:
    txn_id: str
    user_id: str
    wallet: str
    chain: str
    purpose: str
    issued_at: int
    expires_at: int
    consumed: bool = False


@dataclass
class AccessSession:
    access_id: str
    user_id: str
    family_id: str
    issued_at: int
    expires_at: int
    revoked: bool = False


@dataclass
class RefreshSession:
    refresh_id: str
    user_id: str
    family_id: str
    issued_at: int
    expires_at: int
    consumed: bool = False
    revoked: bool = False


@dataclass
class LifecycleResult:
    status: int
    code: int
    data: dict[str, Any] = field(default_factory=dict)
    changed: bool = False


class LifecycleSimulator:
    def __init__(
        self,
        policy: LifecyclePolicy = LifecyclePolicy.HARDENED,
        now: int = 1_000,
        profile: LifecycleProfile | None = None,
    ) -> None:
        self.policy = policy
        self.now = now
        self.profile = profile
        self.nonces: dict[str, NonceRecord] = {}
        self.tickets: dict[str, VerificationTicket] = {}
        self.access_sessions: dict[str, AccessSession] = {}
        self.refresh_sessions: dict[str, RefreshSession] = {}
        self.family_contexts: dict[str, IdentityContext] = {}
        self.wallet_links: dict[str, set[str]] = {}
        self._counter = 0

    def _id(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}-{self._counter}"

    def advance(self, seconds: int) -> None:
        if seconds < 0:
            raise ValueError("seconds must be non-negative")
        self.now += seconds

    # --- Profile-derived defaults --------------------------------------------------

    def _default_access_ttl(self) -> int:
        if self.profile is not None:
            return int(self.profile.access_ttl_seconds.value)
        return 900

    def _default_refresh_ttl(self) -> int:
        if self.profile is not None:
            return int(self.profile.refresh_ttl_seconds.value)
        return 30 * 86400

    def _default_nonce_ttl(self) -> int:
        if self.profile is not None:
            return int(self.profile.nonce_ttl_seconds.value)
        return 120

    def _default_ticket_ttl(self) -> int:
        if self.profile is not None:
            return int(self.profile.ticket_ttl_seconds.value)
        return 120

    def _profile_rule(self, name: str, default: bool) -> bool:
        if self.profile is None:
            return default
        evidence = self.profile.rules.get(name)
        if evidence is None:
            return default
        return bool(evidence.value)

    def _refresh_rotates(self) -> bool:
        # Default true: abstract hardened behavior rotates. Observed profile
        # may set this to False, which mirrors the REFRESH_REUSE policy for
        # hardened-with-observed-profile runs.
        return self._profile_rule("refresh_rotates", True)

    def _logout_revokes_family(self) -> bool:
        return self._profile_rule("logout_revokes_family", True)

    def _binding_policy(self) -> BindingPolicy:
        if self.profile is not None:
            return self.profile.binding_policy
        return BindingPolicy()

    def issue_nonce(
        self,
        user_id: str,
        wallet: str,
        chain: str,
        purpose: str,
        ttl: int | None = None,
    ) -> LifecycleResult:
        if ttl is None:
            ttl = self._default_nonce_ttl()
        nonce_id = self._id("nonce")
        self.nonces[nonce_id] = NonceRecord(
            nonce_id=nonce_id,
            user_id=user_id,
            wallet=wallet,
            chain=chain,
            purpose=purpose,
            issued_at=self.now,
            expires_at=self.now + ttl,
        )
        return LifecycleResult(200, 0, {"nonce_id": nonce_id, "expires_at": self.now + ttl}, True)

    def verify_signature(
        self,
        actor_user_id: str,
        nonce_id: str,
        signed_wallet: str,
        chain: str,
        purpose: str,
        signature_valid: bool,
        ttl: int | None = None,
    ) -> LifecycleResult:
        if ttl is None:
            ttl = self._default_ticket_ttl()
        nonce = self.nonces.get(nonce_id)
        if not nonce:
            return LifecycleResult(404, 40410000, {})
        if nonce.expires_at <= self.now:
            return LifecycleResult(410, 41010000, {})
        if nonce.consumed and self.policy != LifecyclePolicy.NONCE_REPLAY:
            return LifecycleResult(409, 40910000, {})
        if not signature_valid:
            return LifecycleResult(401, 40110000, {})

        valid_user = nonce.user_id == actor_user_id
        valid_wallet = nonce.wallet == signed_wallet
        valid_chain = nonce.chain == chain
        valid_purpose = nonce.purpose == purpose
        if self.policy == LifecyclePolicy.SIGNATURE_SUBSTITUTION:
            valid_wallet = True
        if not (valid_user and valid_wallet and valid_chain and valid_purpose):
            return LifecycleResult(403, 40310000, {})

        nonce.consumed = True
        txn_id = self._id("txn")
        self.tickets[txn_id] = VerificationTicket(
            txn_id=txn_id,
            user_id=actor_user_id,
            wallet=signed_wallet,
            chain=chain,
            purpose=purpose,
            issued_at=self.now,
            expires_at=self.now + ttl,
        )
        return LifecycleResult(200, 0, {"txn_id": txn_id, "expires_at": self.now + ttl}, True)

    def consume_ticket(
        self,
        actor_user_id: str,
        txn_id: str,
        requested_wallet: str,
        chain: str,
        purpose: str,
    ) -> LifecycleResult:
        ticket = self.tickets.get(txn_id)
        if not ticket:
            return LifecycleResult(404, 40411000, {})
        if ticket.expires_at <= self.now:
            return LifecycleResult(410, 41011000, {})
        if ticket.consumed and self.policy != LifecyclePolicy.TXN_REPLAY:
            return LifecycleResult(409, 40911000, {})

        valid_user = ticket.user_id == actor_user_id
        valid_wallet = ticket.wallet == requested_wallet
        valid_chain = ticket.chain == chain
        valid_purpose = ticket.purpose == purpose
        if self.policy == LifecyclePolicy.TXN_WALLET_SUBSTITUTION:
            valid_wallet = True
        if self.policy == LifecyclePolicy.TXN_CHAIN_CONFUSION:
            valid_chain = True
        if self.policy == LifecyclePolicy.TXN_PURPOSE_CONFUSION:
            valid_purpose = True
        if not (valid_user and valid_wallet and valid_chain and valid_purpose):
            return LifecycleResult(403, 40311000, {})

        ticket.consumed = True
        links = self.wallet_links.setdefault(actor_user_id, set())
        changed = requested_wallet not in links
        links.add(requested_wallet)
        return LifecycleResult(200, 0, {"wallet": requested_wallet, "linked": True}, changed)

    def create_session(
        self,
        user_id: str,
        access_ttl: int | None = None,
        refresh_ttl: int | None = None,
        identity_context: IdentityContext | None = None,
    ) -> LifecycleResult:
        if access_ttl is None:
            access_ttl = self._default_access_ttl()
        if refresh_ttl is None:
            refresh_ttl = self._default_refresh_ttl()
        family_id = self._id("family")
        access_id = self._id("access")
        refresh_id = self._id("refresh")
        self.access_sessions[access_id] = AccessSession(
            access_id, user_id, family_id, self.now, self.now + access_ttl
        )
        self.refresh_sessions[refresh_id] = RefreshSession(
            refresh_id, user_id, family_id, self.now, self.now + refresh_ttl
        )
        if identity_context is not None:
            self.family_contexts[family_id] = identity_context
        return LifecycleResult(200, 0, {
            "access_id": access_id,
            "refresh_id": refresh_id,
            "family_id": family_id,
        }, True)

    def validate_access(
        self,
        access_id: str,
        presented_context: IdentityContext | None = None,
    ) -> LifecycleResult:
        token = self.access_sessions.get(access_id)
        if not token or token.revoked:
            return LifecycleResult(401, 40112000, {})
        if token.expires_at <= self.now:
            return LifecycleResult(401, 40112001, {})

        expected = self.family_contexts.get(token.family_id)
        policy = self._binding_policy()
        # Only enforce binding when the profile requires at least one binding
        # beyond user_id (which is already implicit in the access token's
        # user_id claim). If no context was recorded at session creation but
        # policy demands one, that's a configuration bug -- fail closed.
        needs_binding = any((
            policy.bind_client, policy.bind_device, policy.bind_fingerprint,
            policy.bind_jti, policy.bind_app, policy.bind_platform,
        ))
        if needs_binding:
            if expected is None or presented_context is None:
                return LifecycleResult(401, 40112002, {"reason": "identity_binding_required"})
            if not context_matches(expected, presented_context, policy):
                return LifecycleResult(401, 40112003, {"reason": "identity_binding_mismatch"})

        return LifecycleResult(200, 0, {"user_id": token.user_id, "family_id": token.family_id})

    def rotate_refresh(
        self,
        refresh_id: str,
        access_ttl: int | None = None,
        refresh_ttl: int | None = None,
    ) -> LifecycleResult:
        if access_ttl is None:
            access_ttl = self._default_access_ttl()
        if refresh_ttl is None:
            refresh_ttl = self._default_refresh_ttl()
        token = self.refresh_sessions.get(refresh_id)
        if not token or token.revoked:
            return LifecycleResult(401, 40113000, {})
        if token.expires_at <= self.now:
            return LifecycleResult(401, 40113001, {})

        # Non-rotating refresh (observed production behavior when the profile
        # says so) allows repeated use without family revocation. The
        # REFRESH_REUSE policy also allows repeated use, but as an explicit
        # vulnerability model — both paths converge on the same outcome for
        # the token itself, differing only in provenance labeling upstream.
        refresh_rotates = self._refresh_rotates()
        allow_reuse = (
            self.policy == LifecyclePolicy.REFRESH_REUSE
            or not refresh_rotates
        )
        if token.consumed and not allow_reuse:
            self._revoke_family(token.family_id)
            return LifecycleResult(401, 40113002, {"family_revoked": True}, True)

        # When rotation is the observed behavior, consume the old refresh.
        # When observed behavior is non-rotation, leave it usable.
        if refresh_rotates:
            token.consumed = True
        # Old access is invalidated on rotation unless the policy or the
        # observed profile says it survives.
        if refresh_rotates and self.policy != LifecyclePolicy.ACCESS_SURVIVES_ROTATION:
            for access in self.access_sessions.values():
                if access.family_id == token.family_id:
                    access.revoked = True

        new_access = self._id("access")
        new_refresh = self._id("refresh")
        self.access_sessions[new_access] = AccessSession(
            new_access, token.user_id, token.family_id, self.now, self.now + access_ttl
        )
        self.refresh_sessions[new_refresh] = RefreshSession(
            new_refresh, token.user_id, token.family_id, self.now, self.now + refresh_ttl
        )
        return LifecycleResult(200, 0, {
            "access_id": new_access,
            "refresh_id": new_refresh,
            "family_id": token.family_id,
        }, True)

    def logout(self, access_id: str | None = None, refresh_id: str | None = None) -> LifecycleResult:
        family_ids: set[str] = set()
        if access_id and access_id in self.access_sessions:
            family_ids.add(self.access_sessions[access_id].family_id)
        if refresh_id and refresh_id in self.refresh_sessions:
            family_ids.add(self.refresh_sessions[refresh_id].family_id)
        if not family_ids:
            return LifecycleResult(404, 40414000, {})
        revokes = self._logout_revokes_family()
        if self.policy == LifecyclePolicy.LOGOUT_NOT_REVOKING or not revokes:
            return LifecycleResult(200, 0, {"logged_out": True}, False)
        for family_id in family_ids:
            self._revoke_family(family_id)
        return LifecycleResult(200, 0, {"logged_out": True, "families_revoked": len(family_ids)}, True)

    def _revoke_family(self, family_id: str) -> None:
        for access in self.access_sessions.values():
            if access.family_id == family_id:
                access.revoked = True
        for refresh in self.refresh_sessions.values():
            if refresh.family_id == family_id:
                refresh.revoked = True


def _verified_ticket(sim: LifecycleSimulator) -> str:
    nonce_id = sim.issue_nonce("user-a", "wallet-a", "bsc", "bind_wallet").data["nonce_id"]
    result = sim.verify_signature("user-a", nonce_id, "wallet-a", "bsc", "bind_wallet", True)
    return result.data.get("txn_id", "missing")


def run_lifecycle_matrix(profile: LifecycleProfile | None = None) -> list[dict[str, Any]]:
    """Run each lifecycle vulnerability probe in an isolated simulator.

    Isolation is essential: a failed substitution must not be mislabeled as a
    replay baseline, and refresh-reuse detection must not revoke the family
    before the logout-revocation probe runs.

    When ``profile`` is supplied, every simulator in the matrix inherits its
    TTLs, binding policy, and refresh/logout observed rules. This surfaces
    the important calibration signal: the HARDENED row is only *clean* under
    an abstract policy set; under an observed profile with e.g.
    ``refresh_rotates=False``, the HARDENED row will show ``refresh_reuse=True``
    because that reflects observed production, not a vulnerability the policy
    is trying to model.
    """
    results: list[dict[str, Any]] = []
    for policy in LifecyclePolicy:
        nonce_replay_sim = LifecycleSimulator(policy, profile=profile)
        nonce_id = nonce_replay_sim.issue_nonce(
            "user-a", "wallet-a", "bsc", "bind_wallet"
        ).data["nonce_id"]
        first_verify = nonce_replay_sim.verify_signature(
            "user-a", nonce_id, "wallet-a", "bsc", "bind_wallet", True
        )
        second_verify = nonce_replay_sim.verify_signature(
            "user-a", nonce_id, "wallet-a", "bsc", "bind_wallet", True
        )

        signature_sim = LifecycleSimulator(policy, profile=profile)
        signature_nonce = signature_sim.issue_nonce(
            "user-a", "wallet-a", "bsc", "bind_wallet"
        ).data["nonce_id"]
        signature_substitution = signature_sim.verify_signature(
            "user-a", signature_nonce, "wallet-b", "bsc", "bind_wallet", True
        )

        wallet_sim = LifecycleSimulator(policy, profile=profile)
        wallet_substitution = wallet_sim.consume_ticket(
            "user-a", _verified_ticket(wallet_sim), "wallet-b", "bsc", "bind_wallet"
        )

        chain_sim = LifecycleSimulator(policy, profile=profile)
        chain_confusion = chain_sim.consume_ticket(
            "user-a", _verified_ticket(chain_sim), "wallet-a", "sol", "bind_wallet"
        )

        purpose_sim = LifecycleSimulator(policy, profile=profile)
        purpose_confusion = purpose_sim.consume_ticket(
            "user-a", _verified_ticket(purpose_sim), "wallet-a", "bsc", "unbind_wallet"
        )

        replay_sim = LifecycleSimulator(policy, profile=profile)
        replay_txn = _verified_ticket(replay_sim)
        first_consume = replay_sim.consume_ticket(
            "user-a", replay_txn, "wallet-a", "bsc", "bind_wallet"
        )
        second_consume = replay_sim.consume_ticket(
            "user-a", replay_txn, "wallet-a", "bsc", "bind_wallet"
        )

        rotation_sim = LifecycleSimulator(policy, profile=profile)
        rotation_session = rotation_sim.create_session("user-a").data
        rotation_sim.rotate_refresh(rotation_session["refresh_id"])
        old_access_valid = rotation_sim.validate_access(
            rotation_session["access_id"]
        ).code == 0

        refresh_sim = LifecycleSimulator(policy, profile=profile)
        refresh_session = refresh_sim.create_session("user-a").data
        refresh_sim.rotate_refresh(refresh_session["refresh_id"])
        refresh_reused = (
            refresh_sim.rotate_refresh(refresh_session["refresh_id"]).code == 0
        )

        logout_sim = LifecycleSimulator(policy, profile=profile)
        logout_session = logout_sim.create_session("user-a").data
        logout_sim.logout(refresh_id=logout_session["refresh_id"])
        post_logout_valid = (
            logout_sim.validate_access(logout_session["access_id"]).code == 0
        )

        results.append({
            "policy": policy.value,
            "nonce_replay": first_verify.code == 0 and second_verify.code == 0,
            "signature_substitution": signature_substitution.code == 0,
            "txn_wallet_substitution": wallet_substitution.changed,
            "txn_chain_confusion": chain_confusion.code == 0,
            "txn_purpose_confusion": purpose_confusion.code == 0,
            "txn_replay": first_consume.code == 0 and second_consume.code == 0,
            "refresh_reuse": refresh_reused,
            "logout_not_revoking": post_logout_valid,
            "access_survives_rotation": old_access_valid,
        })
    return results
