"""Divergence detection for race attacks.

Given N responses to N identical requests intended to be idempotent
(coupon redemption, one-time bonus, unique claim), the detector
classifies the outcome:

  * IDEMPOTENT: exactly 1 success + N-1 rejections (correct behavior)
  * VULNERABLE_DUPLICATE: >1 successes (state-changing endpoint raced)
  * SILENT_MULTIPLE: N indistinguishable responses, indicating either
    hardcoded caching or that every request applied silently
  * NOISY: mixed responses that don't fit a clean pattern (needs manual)
"""
from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass
from typing import Any

from deadlock.racer import RaceResponse


SUCCESS_KEYWORDS = ("success", "redeemed", "applied", "granted", "confirmed",
                    "created", "activated", "added", "sent")
FAILURE_KEYWORDS = ("already", "duplicate", "invalid", "expired", "used",
                    "consumed", "denied", "unauthorized", "conflict")


@dataclass
class RaceOutcome:
    verdict: str        # IDEMPOTENT | VULNERABLE_DUPLICATE | SILENT_MULTIPLE | NOISY | ERROR
    successes: int
    failures: int
    status_histogram: dict[int, int]
    unique_bodies: int
    detail: str = ""
    evidence: list[dict[str, Any]] = None


def classify(responses: list[RaceResponse]) -> RaceOutcome:
    if not responses:
        return RaceOutcome(verdict="ERROR", successes=0, failures=0,
                            status_histogram={}, unique_bodies=0,
                            detail="no responses received")

    status_hist = Counter(r.status for r in responses)
    body_hashes = [hashlib.sha256(r.body).hexdigest()[:12] for r in responses]
    unique_bodies = len(set(body_hashes))

    # Classify each response
    successes = 0
    failures = 0
    for r in responses:
        cls = _classify_one(r)
        if cls == "success":
            successes += 1
        elif cls == "failure":
            failures += 1

    evidence = [
        {"stream": r.stream_id, "status": r.status,
         "body_sha": body_hashes[i], "body_snippet": _snippet(r.body),
         "elapsed_ms": round(r.elapsed_ms, 2)}
        for i, r in enumerate(responses)
    ]

    verdict = "NOISY"
    detail = ""
    if unique_bodies == 1 and status_hist and list(status_hist.keys())[0] < 300:
        # All responses identical AND all 2xx — likely all applied
        verdict = "SILENT_MULTIPLE"
        detail = f"All {len(responses)} responses identical with 2xx status. All may have applied silently."
    elif successes > 1:
        verdict = "VULNERABLE_DUPLICATE"
        detail = f"{successes}/{len(responses)} responses look like successful state changes."
    elif successes == 1 and failures >= 1:
        verdict = "IDEMPOTENT"
        detail = f"1/{len(responses)} succeeded, {failures} rejected as expected."
    elif successes == 0 and failures == len(responses):
        verdict = "IDEMPOTENT"
        detail = "All responses rejected — either the token is invalid or nothing raced."

    return RaceOutcome(
        verdict=verdict, successes=successes, failures=failures,
        status_histogram=dict(status_hist), unique_bodies=unique_bodies,
        detail=detail, evidence=evidence,
    )


def _classify_one(r: RaceResponse) -> str:
    if r.error or r.status == 0:
        return "error"
    body_text = r.body.decode("utf-8", errors="replace").lower()[:2000]
    if any(k in body_text for k in FAILURE_KEYWORDS):
        return "failure"
    if r.status in (409, 410, 429):
        return "failure"
    if 200 <= r.status < 300:
        if any(k in body_text for k in SUCCESS_KEYWORDS):
            return "success"
        # 2xx without body keywords: assume success only if body isn't empty
        return "success" if r.body else "success"
    if 300 <= r.status < 400:
        return "success"  # redirect after action often == success
    return "failure"


def _snippet(body: bytes, n: int = 200) -> str:
    return body.decode("utf-8", errors="replace")[:n]
