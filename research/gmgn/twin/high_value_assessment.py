"""Offline prioritization for high-impact authorization and session hypotheses.

This module never sends traffic and never confirms a vulnerability from endpoint
names alone. It ranks redacted endpoint contracts for controlled, non-destructive
validation of account takeover, session persistence, transaction-authority
confusion, cross-account writes, and fund-impact paths.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .confidence import Confidence
from .surface_diff import SurfaceRecord


SESSION_WORDS = {
    "account", "access", "auth", "device", "login", "logout", "refresh",
    "session", "token", "verify",
}
AUTHORITY_WORDS = {
    "approve", "bind", "execute", "nonce", "permit", "sign", "signature",
    "signer", "trade", "transaction", "txn", "wallet",
}
FUND_WORDS = {
    "allowance", "cashback", "claim", "execute", "order", "payout", "send",
    "swap", "transfer", "withdraw",
}
MUTATION_WORDS = {
    "approve", "bind", "cancel", "claim", "create", "delete", "execute",
    "remove", "send", "set", "submit", "swap", "transfer", "unbind",
    "update", "withdraw",
}
TOKEN_KEYS = {
    "access_token", "authorization", "cookie", "jti", "nonce", "refresh_token",
    "session", "sid", "signature", "token", "trade_token", "txn_id",
}
WALLET_KEYS = {
    "address", "from_address", "linked_wallet", "owner_address", "to_address",
    "wallet", "wallet_address", "wallets",
}
OBJECT_KEYS = {
    "claim_id", "invite_code", "order_id", "position_id", "strategy_id",
    "task_id", "transaction_id", "txn_id",
}


def _tokens(path: str) -> set[str]:
    value = path.lower().replace("-", "_")
    return {part for part in value.replace("/", "_").split("_") if part}


@dataclass(frozen=True)
class HighValueAssessment:
    key: str
    method: str
    path: str
    score: int
    tier: str
    confidence: str
    hypotheses: tuple[str, ...]
    reasons: tuple[str, ...]
    safe_controlled_test: str
    confirmation_requirements: tuple[str, ...]
    stop_conditions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "method": self.method,
            "path": self.path,
            "score": self.score,
            "tier": self.tier,
            "confidence": self.confidence,
            "hypotheses": list(self.hypotheses),
            "reasons": list(self.reasons),
            "safe_controlled_test": self.safe_controlled_test,
            "confirmation_requirements": list(self.confirmation_requirements),
            "stop_conditions": list(self.stop_conditions),
        }


def assess_high_value(record: SurfaceRecord) -> HighValueAssessment:
    path_tokens = _tokens(record.path)
    keys = set(record.request_keys)
    hypotheses: set[str] = set()
    reasons: list[str] = []
    requirements: list[str] = []
    score = 0

    session_hits = path_tokens & SESSION_WORDS
    authority_hits = (path_tokens & AUTHORITY_WORDS) | (keys & TOKEN_KEYS)
    fund_hits = path_tokens & FUND_WORDS
    mutation_hits = path_tokens & MUTATION_WORDS
    wallet_hits = keys & WALLET_KEYS
    object_hits = keys & OBJECT_KEYS
    token_hits = keys & TOKEN_KEYS

    if session_hits and (token_hits or {"refresh", "logout", "session", "access"} & path_tokens):
        hypotheses.add("session_persistence_or_account_takeover")
        score += 40
        reasons.append("Session/token lifecycle terms appear in the route or request contract.")
        requirements.append(
            "An old controlled credential must survive a real revocation boundary and remain usable on a harmless authenticated endpoint."
        )

    if authority_hits and wallet_hits:
        hypotheses.add("transaction_authority_confusion")
        score += 32
        reasons.append("Wallet identity and token/signature/transaction authority appear together.")
        requirements.append(
            "Authority created for controlled Wallet A must authorize controlled Wallet B without Wallet B approval, with a program-approved observable effect."
        )

    if fund_hits and (wallet_hits or object_hits or token_hits):
        hypotheses.add("fund_impact_path")
        score += 34
        reasons.append("The route combines a fund-sensitive action with wallet, object, or authority inputs.")
        requirements.append(
            "Impact must be demonstrated only through a reversible, zero-value, or explicitly program-approved controlled action; previews and unsigned builders do not count."
        )

    if mutation_hits and (wallet_hits or object_hits):
        hypotheses.add("cross_account_state_change")
        score += 22
        reasons.append("A state-changing route accepts a wallet or object identifier.")
        requirements.append(
            "Account A must cause a persistent change to the exact Account B object, verified by Account B in a fresh session."
        )

    if record.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        score += 5
        reasons.append("The HTTP method can mutate server state.")
    if record.auth_observed:
        score += 8
        reasons.append("Authentication was observed in production traffic.")
    if record.confidence is Confidence.OBSERVED_PRODUCTION:
        score += 9
        reasons.append("The endpoint contract was observed in production traffic.")
    elif record.confidence is Confidence.INFERRED_FRONTEND:
        score += 2
        reasons.append("The endpoint is frontend-inferred and must be production-confirmed first.")
    else:
        score -= 10
        reasons.append("The endpoint is hypothetical or synthetic and cannot support a production finding.")

    score = max(0, min(score, 100))
    tier = "critical-review" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"

    if "session_persistence_or_account_takeover" in hypotheses:
        safe_test = (
            "Using one controlled account, compare credential usability before and after normal logout or session revocation; "
            "test only a harmless caller-scoped endpoint and record whether the old credential still works."
        )
    elif "transaction_authority_confusion" in hypotheses:
        safe_test = (
            "Using two wallets and accounts you own, establish an owner baseline, substitute only the controlled wallet/object identity, "
            "and stop before signing, broadcasting, or moving funds unless the program explicitly authorizes a zero-value test."
        )
    elif "cross_account_state_change" in hypotheses:
        safe_test = (
            "Create a disposable object with controlled Account B, attempt the same request from controlled Account A, "
            "then verify the exact B object from a fresh B session."
        )
    else:
        safe_test = "Collect a redacted production contract and establish a legitimate owner baseline before any controlled test."

    stop_conditions = (
        "Stop if the target wallet, account, or object is not exclusively controlled by the researcher.",
        "Stop if the test requires a third-party private key, signature, credential, or session.",
        "Stop before broadcasting a transaction or moving real funds unless explicitly authorized by the program.",
        "Do not confirm from HTTP 200, code 0, an unsigned transaction, a quote, or a downstream error alone.",
        "Stop if the legitimate owner baseline does not succeed.",
    )

    return HighValueAssessment(
        key=record.key,
        method=record.method.upper(),
        path=record.path,
        score=score,
        tier=tier,
        confidence=record.confidence.value,
        hypotheses=tuple(sorted(hypotheses)),
        reasons=tuple(reasons),
        safe_controlled_test=safe_test,
        confirmation_requirements=tuple(requirements),
        stop_conditions=stop_conditions,
    )


def rank_high_value(records: Iterable[SurfaceRecord]) -> list[HighValueAssessment]:
    """Return high-impact candidates first, retaining low scores for completeness."""
    return sorted((assess_high_value(record) for record in records), key=lambda item: (-item.score, item.key))
