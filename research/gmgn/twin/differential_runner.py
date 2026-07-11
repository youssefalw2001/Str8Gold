"""Offline evaluator for owner-baseline versus cross-account captures.

This module does not send network traffic. It consumes already-redacted request,
response, and state snapshots produced by controlled test harnesses.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .state_snapshot import StateChange, StateSnapshot, diff_snapshots, persisted_changes
from .verdict_engine import Verdict, VerdictKind


@dataclass(frozen=True)
class IdentityProof:
    actor_user_id: str
    owner_user_id: str
    actor_wallets: frozenset[str]
    owner_wallets: frozenset[str]
    subject_wallet: str
    isolated_sessions: bool

    @property
    def accounts_distinct(self) -> bool:
        return bool(self.actor_user_id and self.owner_user_id and self.actor_user_id != self.owner_user_id)

    @property
    def ownership_proven(self) -> bool:
        return self.subject_wallet in self.owner_wallets and self.subject_wallet not in self.actor_wallets


@dataclass
class DifferentialEvidence:
    endpoint: str
    method: str
    identity: IdentityProof
    owner_baseline_status: int | None
    owner_baseline_body: Any
    cross_status: int | None
    cross_body: Any
    actor_before: StateSnapshot | None = None
    actor_after: StateSnapshot | None = None
    actor_fresh: StateSnapshot | None = None
    owner_before: StateSnapshot | None = None
    owner_after: StateSnapshot | None = None
    owner_fresh: StateSnapshot | None = None
    private_fields_observed: list[str] = field(default_factory=list)
    unsigned_transaction_only: bool = False
    downstream_error_only: bool = False


def _changes(before: StateSnapshot | None, after: StateSnapshot | None) -> list[StateChange]:
    if not before or not after:
        return []
    return diff_snapshots(before, after)


def _persisted(before: StateSnapshot | None, after: StateSnapshot | None,
               fresh: StateSnapshot | None) -> list[StateChange]:
    if not before or not after or not fresh:
        return []
    return persisted_changes(before, after, fresh)


def evaluate(e: DifferentialEvidence) -> Verdict:
    """Classify evidence conservatively; ambiguity always becomes inconclusive."""
    if not e.identity.accounts_distinct:
        return Verdict(VerdictKind.INCONCLUSIVE, "account identities are not proven distinct")
    if not e.identity.isolated_sessions:
        return Verdict(VerdictKind.INCONCLUSIVE, "account sessions/cookie jars are not isolated")
    if not e.identity.ownership_proven:
        return Verdict(VerdictKind.INCONCLUSIVE, "subject wallet ownership is not positively proven")
    if e.owner_baseline_status is None or e.owner_baseline_status >= 400:
        return Verdict(VerdictKind.INCONCLUSIVE, "legitimate-owner baseline did not succeed")

    actor_persisted = _persisted(e.actor_before, e.actor_after, e.actor_fresh)
    owner_persisted = _persisted(e.owner_before, e.owner_after, e.owner_fresh)
    if actor_persisted or owner_persisted:
        detail = {
            "actor_persisted_changes": [c.to_dict() for c in actor_persisted],
            "owner_persisted_changes": [c.to_dict() for c in owner_persisted],
        }
        return Verdict(VerdictKind.CONFIRMED_PERSISTENT_STATE_CHANGE,
                       "cross-account request caused a state change that survived a fresh session", detail)

    actor_changes = _changes(e.actor_before, e.actor_after)
    owner_changes = _changes(e.owner_before, e.owner_after)
    if actor_changes or owner_changes:
        detail = {
            "actor_changes": [c.to_dict() for c in actor_changes],
            "owner_changes": [c.to_dict() for c in owner_changes],
        }
        return Verdict(VerdictKind.CONFIRMED_CROSS_ACCOUNT_WRITE,
                       "cross-account request caused an observable state mutation", detail)

    if e.private_fields_observed and e.cross_status is not None and e.cross_status < 400:
        return Verdict(VerdictKind.CONFIRMED_CROSS_ACCOUNT_READ,
                       "cross-account response exposed fields classified as non-public",
                       {"private_fields": sorted(set(e.private_fields_observed))})

    if e.unsigned_transaction_only:
        return Verdict(VerdictKind.EXPECTED_TRANSACTION_BUILDER,
                       "response only constructed an unsigned transaction; no cross-account effect proven")
    if e.downstream_error_only:
        return Verdict(VerdictKind.DOWNSTREAM_PROCESSING_ONLY,
                       "request reached downstream logic but no unauthorized read or state change was observed")
    if e.cross_status in {401, 403}:
        return Verdict(VerdictKind.REJECTED, "server rejected the cross-account request")
    return Verdict(VerdictKind.INCONCLUSIVE,
                   "response alone does not prove unauthorized access or impact")
