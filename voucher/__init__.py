"""voucher - gift card / promo / referral fuzzer.

Attack surfaces:
  - Card / code number-space detection from sample codes
  - Predictability analysis (sequential, timestamp-derived, weak PRNG,
    Luhn-checkable)
  - Balance-check enumeration (rate-limit-aware)
  - PIN brute-force with lockout detection
  - Redemption race (via deadlock) for double-spend probing
  - Referral-code self-referral chain probe
"""
from __future__ import annotations

__version__ = "1.0.0"
