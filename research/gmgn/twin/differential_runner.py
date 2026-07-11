"""Offline evaluator for owner-baseline versus cross-account captures.

This module never sends network traffic. It consumes already-redacted request,
response, and state snapshots produced by controlled test harnesses.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .state_snapshot import StateChange, StateSnapshot, diff_snapshots, persisted_changes
from .verdict_engine import Decision, Observation, classify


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
        return bool(
            self.actor_user_id
            and self.owner_user_id
            and self.actor_user_id != self.owner_user_id
        )

    @property
    def ownership_proven(self) -> bool:
        return (
            self.subject_wallet in self.owner_wallets
            and self.subject_wallet not in self.actor_wallets
        )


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
    fields_publicly_derivable: bool = False
    unsigned_transaction_only: bool = False
    downstream_error_only: bool = False


def _changes(before: StateSnapshot | None, after: StateSnapshot | None) -> list[StateChange]:
    if not before or not after:
        return []
    return diff_snapshots(before, after)


def _persisted(
    before: StateSnapshot | None,
    after: StateSnapshot | None,
    fresh: StateSnapshot | None,
) -> list[StateChange]:
    if not before or not after or not fresh:
        return []
    return persisted_changes(before, after, fresh)


def evaluate(e: DifferentialEvidence) -> Decision:
    """Classify evidence conservatively through the shared verdict engine."""
    actor_changes = _changes(e.actor_before, e.actor_after)
    owner_changes = _changes(e.owner_before, e.owner_after)
    actor_persisted = _persisted(e.actor_before, e.actor_after, e.actor_fresh)
    owner_persisted = _persisted(e.owner_before, e.owner_after, e.owner_fresh)

    identity_proven = e.identity.accounts_distinct and e.identity.isolated_sessions
    ownership_proven = e.identity.ownership_proven
    baseline_ok = e.owner_baseline_status is not None and e.owner_baseline_status < 400
    rejected = e.cross_status in {401, 403}

    observation = Observation(
        owner_baseline_ok=baseline_ok,
        cross_request_rejected=rejected,
        private_fields_returned=bool(e.private_fields_observed),
        fields_publicly_derivable=e.fields_publicly_derivable,
        unauthorized_object_created=False,
        unauthorized_state_changed=bool(actor_changes or owner_changes),
        persisted_after_fresh_session=bool(actor_persisted or owner_persisted),
        unsigned_transaction_only=e.unsigned_transaction_only,
        downstream_error_only=e.downstream_error_only,
        identity_isolation_proven=identity_proven,
        ownership_proven=ownership_proven,
    )
    return classify(observation)


def evidence_details(e: DifferentialEvidence) -> dict[str, Any]:
    """Return non-secret structural details suitable for a report appendix."""
    actor_changes = _changes(e.actor_before, e.actor_after)
    owner_changes = _changes(e.owner_before, e.owner_after)
    actor_persisted = _persisted(e.actor_before, e.actor_after, e.actor_fresh)
    owner_persisted = _persisted(e.owner_before, e.owner_after, e.owner_fresh)
    return {
        "endpoint": e.endpoint,
        "method": e.method.upper(),
        "accounts_distinct": e.identity.accounts_distinct,
        "sessions_isolated": e.identity.isolated_sessions,
        "ownership_proven": e.identity.ownership_proven,
        "owner_baseline_status": e.owner_baseline_status,
        "cross_status": e.cross_status,
        "private_fields_observed": sorted(set(e.private_fields_observed)),
        "actor_changes": [change.to_dict() for change in actor_changes],
        "owner_changes": [change.to_dict() for change in owner_changes],
        "actor_persisted_changes": [change.to_dict() for change in actor_persisted],
        "owner_persisted_changes": [change.to_dict() for change in owner_persisted],
    }
