"""Confidence-aware endpoint surface diffing and authorization-risk ranking.

This module is deliberately offline. It merges three evidence classes:

* observed production contracts from redacted HAR captures;
* endpoint paths and parameter names inferred from shipped frontend bundles;
* synthetic/hypothetical contracts used only by the behavioral simulator.

It never upgrades frontend or synthetic evidence to production-confirmed status.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .confidence import Confidence


WALLET_KEYS = {
    "wallet", "wallet_address", "wallets", "address", "from_address",
    "owner_address", "user_address", "bot_address", "linked_wallet",
}
OBJECT_KEYS = {
    "order_id", "claim_id", "strategy_id", "task_id", "position_id",
    "txn_id", "transaction_id", "invite_code", "referral_code",
}
TOKEN_KEYS = {
    "access_token", "refresh_token", "trade_token", "authorization",
    "session", "cookie", "sid", "nonce", "signature",
}
STATE_WORDS = {
    "create", "cancel", "delete", "remove", "update", "edit", "bind",
    "unbind", "claim", "approve", "execute", "submit", "swap", "order",
    "transfer", "withdraw", "set", "refresh", "verify",
}
READ_WORDS = {
    "info", "detail", "list", "history", "status", "allowance", "balance",
    "preview", "simulate", "quote", "query", "get", "records",
}
HIGH_VALUE_WORDS = {
    "wallet", "order", "trade", "token", "claim", "withdraw", "bind",
    "referral", "invite", "mpc", "signature", "nonce", "approve",
}


def _flatten_keys(shape: Any) -> set[str]:
    """Collect field names recursively from a structural request shape."""
    out: set[str] = set()
    if isinstance(shape, Mapping):
        for key, value in shape.items():
            key_s = str(key).lower()
            if key_s not in {"type", "items", "shape", "optional", "one_of"}:
                out.add(key_s)
            out.update(_flatten_keys(value))
    elif isinstance(shape, list):
        for value in shape:
            out.update(_flatten_keys(value))
    return out


def _tokens(path: str) -> set[str]:
    normalized = path.lower().replace("-", "_")
    pieces = normalized.replace("/", "_").split("_")
    return {piece for piece in pieces if piece}


@dataclass(frozen=True)
class SurfaceRecord:
    method: str
    path: str
    confidence: Confidence
    request_keys: frozenset[str] = frozenset()
    auth_observed: bool = False
    source_ids: frozenset[str] = frozenset()
    status_codes: frozenset[int] = frozenset()

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"


@dataclass(frozen=True)
class RiskAssessment:
    key: str
    method: str
    path: str
    score: int
    tier: str
    confidence: str
    categories: tuple[str, ...]
    reasons: tuple[str, ...]
    recommended_test: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "method": self.method,
            "path": self.path,
            "score": self.score,
            "tier": self.tier,
            "confidence": self.confidence,
            "categories": list(self.categories),
            "reasons": list(self.reasons),
            "recommended_test": self.recommended_test,
        }


@dataclass
class SurfaceDiff:
    added: list[SurfaceRecord] = field(default_factory=list)
    removed: list[SurfaceRecord] = field(default_factory=list)
    changed: list[dict[str, Any]] = field(default_factory=list)
    unchanged: list[SurfaceRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        def record(r: SurfaceRecord) -> dict[str, Any]:
            return {
                "key": r.key,
                "confidence": r.confidence.value,
                "request_keys": sorted(r.request_keys),
                "auth_observed": r.auth_observed,
                "source_ids": sorted(r.source_ids),
                "status_codes": sorted(r.status_codes),
            }

        return {
            "added": [record(r) for r in self.added],
            "removed": [record(r) for r in self.removed],
            "changed": self.changed,
            "unchanged": [record(r) for r in self.unchanged],
        }


def records_from_registry(registry: Mapping[str, Any]) -> list[SurfaceRecord]:
    """Convert ContractRegistry.to_dict() output into normalized records."""
    records: list[SurfaceRecord] = []
    for contract in registry.get("contracts", []):
        confidence_raw = contract.get("confidence", Confidence.OBSERVED_PRODUCTION.value)
        try:
            confidence = Confidence(confidence_raw)
        except ValueError:
            confidence = Confidence.HYPOTHETICAL
        records.append(
            SurfaceRecord(
                method=str(contract.get("method", "GET")).upper(),
                path=str(contract.get("path", "/")),
                confidence=confidence,
                request_keys=frozenset(_flatten_keys(contract.get("request_shape"))),
                auth_observed=bool(contract.get("auth_observed")),
                source_ids=frozenset(str(v) for v in contract.get("source_ids", [])),
                status_codes=frozenset(int(v) for v in contract.get("status_codes", []) if isinstance(v, int)),
            )
        )
    return records


def records_from_frontend(paths: Iterable[Mapping[str, Any] | str]) -> list[SurfaceRecord]:
    """Normalize bundle-derived endpoints without pretending they were called."""
    out: list[SurfaceRecord] = []
    for item in paths:
        if isinstance(item, str):
            method, path, keys, source = "UNKNOWN", item, [], "frontend_bundle"
        else:
            method = str(item.get("method") or "UNKNOWN").upper()
            path = str(item.get("path") or item.get("url") or "/")
            keys = item.get("request_keys") or item.get("parameter_names") or []
            source = str(item.get("source_id") or "frontend_bundle")
        out.append(
            SurfaceRecord(
                method=method,
                path=path,
                confidence=Confidence.INFERRED_FRONTEND,
                request_keys=frozenset(str(k).lower() for k in keys),
                source_ids=frozenset({source}),
            )
        )
    return out


def merge_records(records: Iterable[SurfaceRecord]) -> list[SurfaceRecord]:
    """Merge duplicate keys while retaining the strongest available provenance."""
    rank = {
        Confidence.OBSERVED_PRODUCTION: 5,
        Confidence.INFERRED_FRONTEND: 4,
        Confidence.INFERRED_RESPONSE: 3,
        Confidence.HYPOTHETICAL: 2,
        Confidence.SYNTHETIC_ONLY: 1,
    }
    merged: dict[str, SurfaceRecord] = {}
    for record in records:
        previous = merged.get(record.key)
        if previous is None:
            merged[record.key] = record
            continue
        confidence = previous.confidence if rank[previous.confidence] >= rank[record.confidence] else record.confidence
        merged[record.key] = SurfaceRecord(
            method=record.method,
            path=record.path,
            confidence=confidence,
            request_keys=previous.request_keys | record.request_keys,
            auth_observed=previous.auth_observed or record.auth_observed,
            source_ids=previous.source_ids | record.source_ids,
            status_codes=previous.status_codes | record.status_codes,
        )
    return [merged[k] for k in sorted(merged)]


def diff_surfaces(old: Iterable[SurfaceRecord], new: Iterable[SurfaceRecord]) -> SurfaceDiff:
    old_map = {r.key: r for r in old}
    new_map = {r.key: r for r in new}
    result = SurfaceDiff()

    for key in sorted(new_map.keys() - old_map.keys()):
        result.added.append(new_map[key])
    for key in sorted(old_map.keys() - new_map.keys()):
        result.removed.append(old_map[key])
    for key in sorted(old_map.keys() & new_map.keys()):
        before, after = old_map[key], new_map[key]
        changes: dict[str, Any] = {"key": key}
        if before.request_keys != after.request_keys:
            changes["request_keys_added"] = sorted(after.request_keys - before.request_keys)
            changes["request_keys_removed"] = sorted(before.request_keys - after.request_keys)
        if before.auth_observed != after.auth_observed:
            changes["auth_observed"] = {"before": before.auth_observed, "after": after.auth_observed}
        if before.status_codes != after.status_codes:
            changes["status_codes_added"] = sorted(after.status_codes - before.status_codes)
            changes["status_codes_removed"] = sorted(before.status_codes - after.status_codes)
        if before.confidence != after.confidence:
            changes["confidence"] = {"before": before.confidence.value, "after": after.confidence.value}
        if len(changes) > 1:
            result.changed.append(changes)
        else:
            result.unchanged.append(after)
    return result


def assess_risk(record: SurfaceRecord) -> RiskAssessment:
    path_tokens = _tokens(record.path)
    all_keys = set(record.request_keys)
    categories: set[str] = set()
    reasons: list[str] = []
    score = 0

    wallet_hits = all_keys & WALLET_KEYS
    object_hits = all_keys & OBJECT_KEYS
    token_hits = all_keys & TOKEN_KEYS
    state_hits = path_tokens & STATE_WORDS
    read_hits = path_tokens & READ_WORDS
    high_hits = path_tokens & HIGH_VALUE_WORDS

    if wallet_hits:
        score += 25
        categories.add("wallet_scoped")
        reasons.append(f"Accepts wallet identity fields: {', '.join(sorted(wallet_hits))}.")
    if object_hits:
        score += 24
        categories.add("object_scoped")
        reasons.append(f"Accepts object identifiers: {', '.join(sorted(object_hits))}.")
    if token_hits:
        score += 22
        categories.add("token_or_signature")
        reasons.append(f"Touches token/signature material: {', '.join(sorted(token_hits))}.")
    if state_hits:
        score += 22
        categories.add("state_changing")
        reasons.append(f"Path suggests a state-changing action: {', '.join(sorted(state_hits))}.")
    elif record.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        score += 10
        categories.add("possibly_state_changing")
        reasons.append("Uses a mutation-capable HTTP method.")
    if read_hits and (wallet_hits or object_hits):
        score += 12
        categories.add("idor_read_candidate")
        reasons.append("Read-style route is keyed by a wallet or object identifier.")
    if high_hits:
        score += min(15, 3 * len(high_hits))
        reasons.append(f"High-value domain terms present: {', '.join(sorted(high_hits))}.")
    if record.auth_observed:
        score += 8
        categories.add("authenticated")
        reasons.append("Authorization was observed in a production capture.")
    if record.confidence is Confidence.OBSERVED_PRODUCTION:
        score += 8
        reasons.append("Endpoint contract was observed in production traffic.")
    elif record.confidence is Confidence.INFERRED_FRONTEND:
        score += 3
        reasons.append("Endpoint appears in shipped frontend code but is not production-confirmed.")
    else:
        score -= 8
        reasons.append("Endpoint is hypothetical or synthetic and must not be treated as live.")

    score = max(0, min(score, 100))
    tier = "critical-review" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"

    if "token_or_signature" in categories and "wallet_scoped" in categories:
        recommended = "Test wallet/chain/purpose binding, expiry, single-use enforcement, and cross-account token substitution."
    elif "state_changing" in categories and "object_scoped" in categories:
        recommended = "Create an object with Account B, then test Account A read/modify/cancel against that exact object and verify Account B state."
    elif "idor_read_candidate" in categories:
        recommended = "Compare owner baseline with Account A using the same controlled Wallet B or object ID; classify returned fields as public or private."
    elif "wallet_scoped" in categories:
        recommended = "Run a two-account owner-baseline comparison and require persistent state evidence before confirming authorization failure."
    else:
        recommended = "Collect a redacted production contract before designing any live authorization test."

    return RiskAssessment(
        key=record.key,
        method=record.method.upper(),
        path=record.path,
        score=score,
        tier=tier,
        confidence=record.confidence.value,
        categories=tuple(sorted(categories)),
        reasons=tuple(reasons),
        recommended_test=recommended,
    )


def rank_surface(records: Iterable[SurfaceRecord]) -> list[RiskAssessment]:
    return sorted((assess_risk(r) for r in records), key=lambda r: (-r.score, r.key))
