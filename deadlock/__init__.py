"""deadlock - HTTP/2 single-packet race condition + state-machine framework.

Two attack primitives:

  1. Single-packet HTTP/2 burst. Open one TLS+H2 connection, prepare N
     stream frames, write them into the socket in a single send() call.
     Server sees N requests arrive within microseconds \u2014 races on
     coupon redemption, gift-card double-claim, referral-bonus farming,
     order duplication, race-to-elevate-role, etc.

  2. State-machine probes. Given an ordered sequence of requests
     representing a business flow (signup \u2192 confirm \u2192 login \u2192
     upgrade), deadlock replays with steps reordered / skipped / rewound
     and reports which flows accept out-of-band state transitions.
"""
from __future__ import annotations

__version__ = "1.0.0"
