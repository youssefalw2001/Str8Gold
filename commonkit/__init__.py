"""commonkit - shared kernel for the attack-suite toolkit.

Provides HTTP session builder, response diff, JWT encode/decode, wordlists,
SQLite cache, and base report emitters used by wraith, deadlock, greed,
siphon, voucher, phantom.
"""
from __future__ import annotations

__version__ = "1.0.0"

from commonkit.session import build_session, DEFAULT_HEADERS
from commonkit.diff import ResponseDiff, response_signature
from commonkit.jwt_util import (
    decode_jwt, encode_jwt, sign_hs, sign_none, brute_hs256,
)
from commonkit.report import Finding, Severity, Report, HTML_TEMPLATE
from commonkit.cache import Cache

__all__ = [
    "build_session", "DEFAULT_HEADERS",
    "ResponseDiff", "response_signature",
    "decode_jwt", "encode_jwt", "sign_hs", "sign_none", "brute_hs256",
    "Finding", "Severity", "Report", "HTML_TEMPLATE",
    "Cache",
]
