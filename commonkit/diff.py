"""Response comparison utilities.

Every auth-bypass mutation needs to answer one question: did the server
respond differently than the baseline? This module provides a robust
signature function that survives noise (timestamps, CSRF tokens, session
IDs) while catching real content changes.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

# strip common per-request noise before signing
_NOISE = [
    re.compile(r"csrf[_-]?token=[\"']?[a-zA-Z0-9\-_]+[\"']?", re.IGNORECASE),
    re.compile(r"nonce=[\"']?[a-zA-Z0-9\-_]+[\"']?", re.IGNORECASE),
    re.compile(r"\b[0-9a-f]{32,64}\b"),                     # hex hashes
    re.compile(r"\b[0-9]{10,13}\b"),                        # unix ts
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"),  # iso
    re.compile(r"session[_-]?id=[a-zA-Z0-9\-_]+", re.IGNORECASE),
    re.compile(r"request[_-]?id=[a-zA-Z0-9\-_]+", re.IGNORECASE),
]


def response_signature(
    status: int, body: str, headers: dict[str, str] | None = None,
) -> str:
    """Signature over (status, denoised body, filtered headers)."""
    b = body or ""
    for r in _NOISE:
        b = r.sub("", b)
    # collapse whitespace
    b = re.sub(r"\s+", " ", b).strip()
    header_kv = ""
    if headers:
        keep = ("content-type", "www-authenticate", "location", "x-frame-options")
        header_kv = "|".join(
            f"{k.lower()}:{v}" for k, v in headers.items()
            if k.lower() in keep
        )
    h = hashlib.sha256(f"{status}|{header_kv}|{b}".encode("utf-8", "replace")).hexdigest()
    return h[:16]


@dataclass
class ResponseDiff:
    baseline_status: int
    baseline_sig: str
    baseline_length: int
    candidate_status: int
    candidate_sig: str
    candidate_length: int

    @property
    def changed(self) -> bool:
        return self.baseline_sig != self.candidate_sig

    @property
    def size_delta(self) -> int:
        return self.candidate_length - self.baseline_length

    def score(self) -> float:
        """0.0 = identical, 1.0 = wildly different. Rough diff-score."""
        if not self.changed:
            return 0.0
        s = 0.4  # signature differs
        # status class change
        if self.baseline_status // 100 != self.candidate_status // 100:
            s += 0.4
        elif self.baseline_status != self.candidate_status:
            s += 0.2
        # size delta
        if self.baseline_length:
            ratio = abs(self.size_delta) / max(self.baseline_length, 1)
            s += min(ratio, 0.2)
        return min(s, 1.0)


def diff(baseline: dict, candidate: dict) -> ResponseDiff:
    return ResponseDiff(
        baseline_status=baseline.get("status", 0),
        baseline_sig=response_signature(
            baseline.get("status", 0), baseline.get("body", ""),
            baseline.get("headers"),
        ),
        baseline_length=len(baseline.get("body", "") or ""),
        candidate_status=candidate.get("status", 0),
        candidate_sig=response_signature(
            candidate.get("status", 0), candidate.get("body", ""),
            candidate.get("headers"),
        ),
        candidate_length=len(candidate.get("body", "") or ""),
    )
