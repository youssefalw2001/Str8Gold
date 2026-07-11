"""Offline evaluator for controlled order-object authorization tests.

This module never sends network traffic. It consumes redacted captures produced
from two researcher-owned accounts and classifies whether an exact order object
belonging to Account B was exposed to or modified by Account A.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .differential_runner import IdentityProof
from .verdict_engine import Decision, Observation, classify


@dataclass(frozen=True)
class OrderSnapshot:
    order_id: str
    owner_user_id: str
    wallet_address: str
    status: str
    private_fields: frozenset[str] = frozenset()


@dataclass(frozen=True)
class OrderIdorEvidence:
    endpoint: str
    method: str
    identity: IdentityProof
    owner_baseline_status: int | None
    owner_baseline_order: OrderSnapshot | None
    cross_status: int | None
    cross_body: Any
    cross_order: OrderSnapshot | None = None
    owner_after: OrderSnapshot | None = None
    owner_fresh: OrderSnapshot | None = None
    action: str = "read"  # read, cancel, modify, delete
    publicly_derivable_fields: frozenset[str] = frozenset()


def _baseline_valid(e: OrderIdorEvidence) -> bool:
    order = e.owner_baseline_order
    return bool(
        e.owner_baseline_status is not None
        and e.owner_baseline_status < 400
        and order
        and order.order_id
        and order.owner_user_id == e.identity.owner_user_id
        and order.wallet_address == e.identity.subject_wallet
    )


def _exact_cross_object_returned(e: OrderIdorEvidence) -> bool:
    baseline = e.owner_baseline_order
    cross = e.cross_order
    return bool(
        baseline
        and cross
        and cross.order_id == baseline.order_id
        and cross.owner_user_id == baseline.owner_user_id
        and cross.wallet_address == baseline.wallet_address
    )


def _private_cross_fields(e: OrderIdorEvidence) -> set[str]:
    if not _exact_cross_object_returned(e) or not e.cross_order:
        return set()
    return set(e.cross_order.private_fields) - set(e.publicly_derivable_fields)


def _unauthorized_write(e: OrderIdorEvidence) -> tuple[bool, bool]:
    """Return (state_changed, persisted_after_fresh_session)."""
    if e.action == "read":
        return False, False
    before = e.owner_baseline_order
    after = e.owner_after
    fresh = e.owner_fresh
    if not before or not after:
        return False, False
    same_object = (
        after.order_id == before.order_id
        and after.owner_user_id == before.owner_user_id
        and after.wallet_address == before.wallet_address
    )
    changed = same_object and after.status != before.status
    persisted = bool(
        changed
        and fresh
        and fresh.order_id == before.order_id
        and fresh.status == after.status
    )
    return changed, persisted


def evaluate_order_idor(e: OrderIdorEvidence) -> Decision:
    identity_ok = e.identity.accounts_distinct and e.identity.isolated_sessions
    ownership_ok = e.identity.ownership_proven
    baseline_ok = _baseline_valid(e)
    rejected = e.cross_status in {401, 403, 404}
    private_fields = _private_cross_fields(e)
    state_changed, persisted = _unauthorized_write(e)

    observation = Observation(
        owner_baseline_ok=baseline_ok,
        cross_request_rejected=rejected,
        private_fields_returned=bool(private_fields),
        fields_publicly_derivable=False,
        unauthorized_object_created=False,
        unauthorized_state_changed=state_changed,
        persisted_after_fresh_session=persisted,
        identity_isolation_proven=identity_ok,
        ownership_proven=ownership_ok,
    )
    return classify(observation)


def order_evidence_details(e: OrderIdorEvidence) -> dict[str, Any]:
    state_changed, persisted = _unauthorized_write(e)
    return {
        "endpoint": e.endpoint,
        "method": e.method.upper(),
        "action": e.action,
        "accounts_distinct": e.identity.accounts_distinct,
        "sessions_isolated": e.identity.isolated_sessions,
        "ownership_proven": e.identity.ownership_proven,
        "baseline_valid": _baseline_valid(e),
        "exact_cross_object_returned": _exact_cross_object_returned(e),
        "private_cross_fields": sorted(_private_cross_fields(e)),
        "unauthorized_state_changed": state_changed,
        "persisted_after_fresh_session": persisted,
        "owner_baseline_status": e.owner_baseline_status,
        "cross_status": e.cross_status,
    }
