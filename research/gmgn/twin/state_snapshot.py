"""Canonical state snapshots for two-account authorization testing.

Snapshots are intentionally generic: callers map endpoint-specific responses into
stable sections. This keeps evidence comparison deterministic without embedding
GMGN secrets or assuming one response schema is authoritative.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from typing import Any
import json
import time


VOLATILE_KEYS = {
    "timestamp", "generated_at", "server_time", "request_id", "trace_id",
    "expires_at", "expire_at", "latency_ms", "elapsed_seconds",
}


def canonicalize(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(k): canonicalize(v)
            for k, v in sorted(value.items())
            if str(k).lower() not in VOLATILE_KEYS
        }
    if isinstance(value, list):
        normalized = [canonicalize(v) for v in value]
        try:
            return sorted(normalized, key=lambda item: json.dumps(item, sort_keys=True))
        except TypeError:
            return normalized
    return value


def digest(value: Any) -> str:
    encoded = json.dumps(canonicalize(value), sort_keys=True, separators=(",", ":"), default=str)
    return sha256(encoded.encode()).hexdigest()


@dataclass(frozen=True)
class StateSnapshot:
    account_label: str
    user_id_token: str
    sections: dict[str, Any]
    captured_at: int = field(default_factory=lambda: int(time.time()))
    session_label: str = ""

    def canonical(self) -> dict[str, Any]:
        return canonicalize(self.sections)

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_label": self.account_label,
            "user_id_token": self.user_id_token,
            "session_label": self.session_label,
            "captured_at": self.captured_at,
            "state_digest": digest(self.sections),
            "sections": self.canonical(),
        }


@dataclass(frozen=True)
class StateChange:
    path: str
    before: Any
    after: Any

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "before": self.before, "after": self.after}


def diff_snapshots(before: StateSnapshot, after: StateSnapshot) -> list[StateChange]:
    if before.account_label != after.account_label:
        raise ValueError("cannot diff snapshots from different account labels")
    changes: list[StateChange] = []

    def walk(left: Any, right: Any, path: str) -> None:
        if isinstance(left, dict) and isinstance(right, dict):
            for key in sorted(set(left) | set(right)):
                child = f"{path}.{key}" if path else str(key)
                if key not in left:
                    changes.append(StateChange(child, None, right[key]))
                elif key not in right:
                    changes.append(StateChange(child, left[key], None))
                else:
                    walk(left[key], right[key], child)
            return
        if left != right:
            changes.append(StateChange(path or "$", left, right))

    walk(before.canonical(), after.canonical(), "")
    return changes


def persisted_changes(
    before: StateSnapshot,
    immediate: StateSnapshot,
    fresh_session: StateSnapshot,
) -> list[StateChange]:
    """Return changes present immediately and still present in a fresh session."""
    immediate_map = {c.path: c for c in diff_snapshots(before, immediate)}
    fresh_map = {c.path: c for c in diff_snapshots(before, fresh_session)}
    out = []
    for path, change in immediate_map.items():
        fresh = fresh_map.get(path)
        if fresh and canonicalize(fresh.after) == canonicalize(change.after):
            out.append(fresh)
    return out
