"""Strict verdict rules for controlled two-account authorization tests.

A backend reaching a downstream code path is not enough to call a bug
confirmed.  Confirmation requires an observable unauthorized read, write, or
persistent state transition involving the second researcher-owned account.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    CONFIRMED_CROSS_ACCOUNT_READ = "confirmed_cross_account_read"
    CONFIRMED_CROSS_ACCOUNT_WRITE = "confirmed_cross_account_write"
    CONFIRMED_PERSISTENT_STATE_CHANGE = "confirmed_persistent_state_change"
    DOWNSTREAM_PROCESSING_ONLY = "downstream_processing_only"
    PUBLIC_DATA_ONLY = "public_data_only"
    EXPECTED_TRANSACTION_BUILDER = "expected_transaction_builder"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"
    FALSE_POSITIVE = "false_positive"


@dataclass(frozen=True)
class Observation:
    owner_baseline_ok: bool = False
    cross_request_rejected: bool = False
    private_fields_returned: bool = False
    fields_publicly_derivable: bool = False
    unauthorized_object_created: bool = False
    unauthorized_state_changed: bool = False
    persisted_after_fresh_session: bool = False
    unsigned_transaction_only: bool = False
    downstream_error_only: bool = False
    identity_isolation_proven: bool = False
    ownership_proven: bool = False


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    confidence: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"verdict": self.verdict.value, "confidence": self.confidence, "reason": self.reason}


def classify(o: Observation) -> Decision:
    if not o.identity_isolation_proven or not o.ownership_proven:
        return Decision(Verdict.INCONCLUSIVE, "low", "Account isolation or wallet ownership was not positively established.")
    if not o.owner_baseline_ok:
        return Decision(Verdict.INCONCLUSIVE, "low", "Legitimate-owner baseline did not succeed, so the cross-account comparison is invalid.")
    if o.cross_request_rejected and not o.unauthorized_state_changed:
        return Decision(Verdict.REJECTED, "high", "The server rejected the cross-account request and no state change was observed.")
    if o.unauthorized_state_changed and o.persisted_after_fresh_session:
        return Decision(Verdict.CONFIRMED_PERSISTENT_STATE_CHANGE, "high", "Unauthorized state changed and survived a fresh authenticated session.")
    if o.unauthorized_state_changed or o.unauthorized_object_created:
        return Decision(Verdict.CONFIRMED_CROSS_ACCOUNT_WRITE, "high", "A controlled object or state belonging to the second account was modified or created.")
    if o.private_fields_returned and not o.fields_publicly_derivable:
        return Decision(Verdict.CONFIRMED_CROSS_ACCOUNT_READ, "high", "Non-public account data for the second controlled account was returned.")
    if o.private_fields_returned and o.fields_publicly_derivable:
        return Decision(Verdict.PUBLIC_DATA_ONLY, "medium", "Returned fields appear derivable from public chain or public profile data.")
    if o.unsigned_transaction_only:
        return Decision(Verdict.EXPECTED_TRANSACTION_BUILDER, "medium", "Only an unsigned transaction was constructed; no victim authority or state was obtained.")
    if o.downstream_error_only:
        return Decision(Verdict.DOWNSTREAM_PROCESSING_ONLY, "medium", "The request reached downstream processing, but no unauthorized read or write was demonstrated.")
    return Decision(Verdict.FALSE_POSITIVE, "medium", "No security-relevant cross-account effect was observed.")
