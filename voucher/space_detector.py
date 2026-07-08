"""Detect the format space of a voucher / gift card / promo code.

Given a sample of known codes, infer:
  - length (fixed vs range)
  - charset (digits / uppercase / lowercase / hex / base32 / base58 /
    alphanumeric)
  - delimiter pattern (XXXX-XXXX-XXXX-XXXX vs solid)
  - possible Luhn checksum
  - regex template
  - total number-space size
"""
from __future__ import annotations

import math
import string
from collections import Counter
from dataclasses import dataclass


CHARSETS = {
    "digits": string.digits,
    "upper": string.ascii_uppercase,
    "lower": string.ascii_lowercase,
    "hex_upper": "0123456789ABCDEF",
    "hex_lower": "0123456789abcdef",
    "base32": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
    "base58": "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
    "alnum_upper": string.ascii_uppercase + string.digits,
    "alnum_lower": string.ascii_lowercase + string.digits,
    "alnum": string.ascii_letters + string.digits,
}


@dataclass
class Space:
    charset_name: str
    charset: str
    length_min: int
    length_max: int
    delimiter: str | None
    template: str          # e.g. XXXX-XXXX-XXXX-XXXX
    total_combinations: int
    luhn_valid_sample: int  # count of sample codes passing Luhn


def _guess_charset(sample: str) -> tuple[str, str]:
    for name in ("digits", "hex_upper", "hex_lower", "base32", "base58",
                 "alnum_upper", "alnum_lower", "alnum", "upper", "lower"):
        cs = CHARSETS[name]
        if all(c in cs for c in sample):
            return name, cs
    return "custom", "".join(sorted(set(sample)))


def _luhn_check(code: str) -> bool:
    digits = [int(c) for c in code if c.isdigit()]
    if len(digits) < 2:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def detect_space(samples: list[str]) -> Space:
    if not samples:
        raise ValueError("need at least one sample code")
    clean = [s.strip() for s in samples]
    lengths = [len(s) for s in clean]
    # Detect delimiter (hyphen, space, dot)
    delim_counts = Counter()
    for s in clean:
        for d in ("-", " ", ".", "_"):
            if d in s:
                delim_counts[d] += 1
    delimiter = delim_counts.most_common(1)[0][0] if delim_counts else None

    # Build the "no-delimiter" version for charset detection
    strip_delim = [s.replace(delimiter, "") if delimiter else s for s in clean]
    combined = "".join(strip_delim)
    cs_name, cs = _guess_charset(combined)

    # Template: infer group lengths
    template = "X" * (sum(lengths) // len(lengths))
    if delimiter:
        groups = [len(g) for g in clean[0].split(delimiter)]
        template = delimiter.join("X" * g for g in groups)

    core_len = len(strip_delim[0]) if strip_delim else 0
    total = len(cs) ** core_len if core_len > 0 else 0
    luhn_ok = sum(1 for c in strip_delim if _luhn_check(c))

    return Space(
        charset_name=cs_name, charset=cs,
        length_min=min(lengths), length_max=max(lengths),
        delimiter=delimiter, template=template,
        total_combinations=total, luhn_valid_sample=luhn_ok,
    )


def is_bruteforceable(space: Space, rps: float = 20.0) -> tuple[bool, float]:
    """Estimate whether the space is enumerable in a reasonable time.

    Returns (feasible, hours_to_full_sweep).
    """
    if not space.total_combinations:
        return (False, math.inf)
    hours = space.total_combinations / rps / 3600
    return (hours < 24 * 30, hours)  # feasible if under a month
