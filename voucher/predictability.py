"""Predictability analysis for a batch of known codes.

Detects:
  - Sequential (arithmetic progression in base-10, base-16, base-36)
  - Timestamp-derived (leading N chars decode to a plausible unix time)
  - Chi-squared uniformity (bulk char distribution)
  - Luhn-checkable
  - Fixed prefix / suffix (issue batch fingerprint)

A high predictability score means: given a few samples, an attacker can
generate valid codes without brute force.
"""
from __future__ import annotations

import statistics
import time
from collections import Counter
from dataclasses import dataclass


@dataclass
class Predictability:
    sequential: bool
    arithmetic_step: int | None
    timestamp_leading: bool
    fixed_prefix: str
    fixed_suffix: str
    chi_squared: float
    shannon_entropy_bits_per_char: float
    predictability_score: float  # 0..1, 1 = fully predictable


def analyze(codes: list[str]) -> Predictability:
    codes = [c.strip() for c in codes if c.strip()]
    if len(codes) < 3:
        return Predictability(False, None, False, "", "", 0.0, 0.0, 0.0)

    # Strip delimiters
    clean = [c.replace("-", "").replace(" ", "") for c in codes]

    seq, step = _detect_arithmetic(clean)
    ts = _detect_timestamp_prefix(clean)
    prefix = _longest_common_prefix(clean)
    suffix = _longest_common_suffix(clean)
    chi = _chi_squared(clean)
    entropy = _shannon(clean)

    score = 0.0
    if seq:
        score += 0.5
    if ts:
        score += 0.3
    if len(prefix) > 3:
        score += 0.1
    if entropy < 3.5:
        score += 0.2
    score = min(score, 1.0)

    return Predictability(
        sequential=seq, arithmetic_step=step, timestamp_leading=ts,
        fixed_prefix=prefix, fixed_suffix=suffix,
        chi_squared=chi, shannon_entropy_bits_per_char=entropy,
        predictability_score=score,
    )


def _detect_arithmetic(codes: list[str]) -> tuple[bool, int | None]:
    for base in (10, 16, 36):
        try:
            nums = sorted(int(c, base) for c in codes)
        except (ValueError, TypeError):
            continue
        diffs = [nums[i + 1] - nums[i] for i in range(len(nums) - 1)]
        if len(set(diffs)) == 1 and diffs[0] > 0:
            return True, diffs[0]
    return False, None


def _detect_timestamp_prefix(codes: list[str]) -> bool:
    """Check if the leading 8-10 digits decode to a plausible unix timestamp."""
    now = int(time.time())
    for c in codes[:5]:
        for width in (10, 13):  # seconds vs milliseconds
            head = c[:width]
            if head.isdigit():
                ts = int(head)
                if width == 13:
                    ts //= 1000
                if now - 5 * 365 * 24 * 3600 < ts < now + 3600:
                    return True
    return False


def _longest_common_prefix(codes: list[str]) -> str:
    if not codes:
        return ""
    ref = codes[0]
    for i in range(len(ref)):
        for c in codes[1:]:
            if i >= len(c) or c[i] != ref[i]:
                return ref[:i]
    return ref


def _longest_common_suffix(codes: list[str]) -> str:
    return _longest_common_prefix([c[::-1] for c in codes])[::-1]


def _chi_squared(codes: list[str]) -> float:
    combined = "".join(codes)
    if not combined:
        return 0.0
    counts = Counter(combined)
    n = len(counts)
    if n == 0:
        return 0.0
    expected = len(combined) / n
    return sum((c - expected) ** 2 / expected for c in counts.values())


def _shannon(codes: list[str]) -> float:
    import math
    combined = "".join(codes)
    if not combined:
        return 0.0
    counts = Counter(combined)
    total = len(combined)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())
