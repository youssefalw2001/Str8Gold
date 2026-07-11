"""Offline detection and conservative confirmation of credential-exposure hypotheses.

The auditor works only with redacted structural contracts and controlled A/B evidence.
It never sends traffic, stores credential values, or treats a field name as proof of a
usable token disclosure.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping


CREDENTIAL_KEYS = {
    "access_token", "refresh_token", "trade_token", "id_token", "oauth_token",
    "authorization", "bearer", "cookie", "set_cookie", "session", "session_id",
    "sid", "api_key", "secret", "private_key", "login_ticket", "auth_ticket",
}
CREDENTIAL_FRAGMENTS = (
    "access_token", "refresh_token", "trade_token", "oauth", "authorization",
    "session_token", "login_ticket", "auth_ticket", "bearer", "cookie",
)
SELECTOR_KEYS = {
    "user_id", "account_id", "session_id", "device_id", "client_id", "wallet",
    "wallet_address", "address", "connection_id", "oauth_id", "ticket_id",
    "order_id", "claim_id", "txn_id", "transaction_id",
}
PATH_SCOPE_WORDS = {
    "account", "auth", "callback", "connect", "device", "login", "oauth",
    "session", "telegram", "token", "twitter", "wallet",
}


def _flatten_keys(value: Any) -> set[str]:
    out: set[str] = set()
    if isinstance(value, Mapping):
        for key, nested in value.items():
            key_s = str(key).lower().replace("-", "_")
            if key_s not in {"type", "items", "shape", "optional", "one_of"}:
                out.add(key_s)
            out.update(_flatten_keys(nested))
    elif isinstance(value, list):
        for nested in value:
            out.update(_flatten_keys(nested))
    return out


def _credential_hits(keys: Iterable[str]) -> set[str]:
    hits: set[str] = set()
    for raw in keys:
        key = raw.lower().replace("-", "_")
        if key in CREDENTIAL_KEYS or any(fragment in key for fragment in CREDENTIAL_FRAGMENTS):
            hits.add(key)
    return hits


def _path_tokens(path: str) -> set[str]:
    value = path.lower().replace("-", "_")
    return {part for part in value.replace("/", "_").split("_") if part}


@dataclass(frozen=True)
class TokenExposureCandidate:
    key: str
    score: int
    tier: str
    credential_fields: tuple[str, ...]
    selector_fields: tuple[str, ...]
    reasons: tuple[str, ...]
    controlled_test: str
    confirmation_requirements: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "score": self.score,
            "tier": self.tier,
            "credential_fields": list(self.credential_fields),
            "selector_fields": list(self.selector_fields),
            "reasons": list(self.reasons),
            "controlled_test": self.controlled_test,
            "confirmation_requirements": list(self.confirmation_requirements),
        }


def assess_contract(contract: Mapping[str, Any]) -> TokenExposureCandidate:
    method = str(contract.get("method", "GET")).upper()
    path = str(contract.get("path", "/"))
    request_keys = _flatten_keys(contract.get("request_shape"))
    request_keys.update(str(k).lower() for k in contract.get("query_keys", []))

    response_keys: set[str] = set()
    for shape in (contract.get("response_shapes") or {}).values():
        response_keys.update(_flatten_keys(shape))

    credential_hits = _credential_hits(response_keys)
    selector_hits = request_keys & SELECTOR_KEYS
    path_hits = _path_tokens(path) & PATH_SCOPE_WORDS
    auth_observed = bool(contract.get("auth_observed"))
    observations = int(contract.get("observations", 0) or 0)

    score = 0
    reasons: list[str] = []
    if credential_hits:
        score += 48
        reasons.append(
            "Observed response shape contains credential-like fields: "
            + ", ".join(sorted(credential_hits)) + "."
        )
    if selector_hits:
        score += 25
        reasons.append(
            "Request accepts account/session/device/object selectors: "
            + ", ".join(sorted(selector_hits)) + "."
        )
    if path_hits:
        score += min(12, 3 * len(path_hits))
        reasons.append("Route is session/account related: " + ", ".join(sorted(path_hits)) + ".")
    if auth_observed:
        score += 8
        reasons.append("Authentication was observed on the endpoint.")
    if observations > 0:
        score += 7
        reasons.append("The response contract was observed in production traffic.")

    score = min(score, 100)
    tier = "critical-review" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"

    requirements = (
        "Controlled Account B must establish a legitimate owner baseline for the exact object or session.",
        "Controlled Account A must receive credential material belonging to B, not A or a public/masked placeholder.",
        "Usability may be checked only on one harmless B-scoped identity endpoint using researcher-owned accounts.",
        "HTTP 200, a JWT-shaped string, or a credential field name alone is not confirmation.",
    )
    controlled_test = (
        "With isolated controlled Accounts A and B, create the session/device/OAuth object as B, repeat the exact read as A "
        "while changing only the B-owned selector, compare response ownership, and revoke both sessions immediately after any harmless usability check."
    )

    return TokenExposureCandidate(
        key=f"{method} {path}",
        score=score,
        tier=tier,
        credential_fields=tuple(sorted(credential_hits)),
        selector_fields=tuple(sorted(selector_hits)),
        reasons=tuple(reasons),
        controlled_test=controlled_test,
        confirmation_requirements=requirements,
    )


def rank_token_exposure(registry: Mapping[str, Any]) -> list[TokenExposureCandidate]:
    """Rank only structural candidates; never claim a vulnerability."""
    candidates = [assess_contract(contract) for contract in registry.get("contracts", [])]
    return sorted(candidates, key=lambda item: (-item.score, item.key))


@dataclass(frozen=True)
class ControlledTokenExposureEvidence:
    accounts_distinct: bool
    sessions_isolated: bool
    owner_baseline_ok: bool
    exact_b_object_returned_to_a: bool
    credential_field_present: bool
    credential_belongs_to_b: bool
    credential_unmasked: bool
    harmless_b_endpoint_usable: bool
    revoked_after_test: bool


def confirm_controlled_exposure(evidence: ControlledTokenExposureEvidence) -> str:
    """Return a conservative verdict for two-account researcher-owned evidence."""
    if not (
        evidence.accounts_distinct
        and evidence.sessions_isolated
        and evidence.owner_baseline_ok
    ):
        return "inconclusive"
    if not evidence.exact_b_object_returned_to_a:
        return "not_exposed"
    if not (
        evidence.credential_field_present
        and evidence.credential_belongs_to_b
        and evidence.credential_unmasked
    ):
        return "candidate_only"
    if evidence.harmless_b_endpoint_usable and evidence.revoked_after_test:
        return "confirmed_controlled_account_takeover"
    return "credential_disclosure_unconfirmed_usability"
