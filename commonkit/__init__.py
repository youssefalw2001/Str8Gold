"""commonkit - shared kernel for the Str8Gold toolkit.

Provides HTTP session builder, response diff, JWT encode/decode, wordlists,
SQLite cache, CLI helpers, and base report emitters used by all tools.
"""
from __future__ import annotations

__version__ = "2.0.0"

from commonkit.session import build_session, managed_session, DEFAULT_HEADERS
from commonkit.diff import ResponseDiff, response_signature
from commonkit.jwt_util import (
    decode_jwt, encode_jwt, sign_hs, sign_none, brute_hs256,
)
from commonkit.report import Finding, Severity, Report, HTML_TEMPLATE
from commonkit.cache import Cache
from commonkit.cli import (
    add_output_args, add_tls_args, setup_logging,
    emit_report, write_reports, exit_code_from_report,
)
from commonkit.retry import with_retry, retry

__all__ = [
    "build_session", "managed_session", "DEFAULT_HEADERS",
    "ResponseDiff", "response_signature",
    "decode_jwt", "encode_jwt", "sign_hs", "sign_none", "brute_hs256",
    "Finding", "Severity", "Report", "HTML_TEMPLATE",
    "Cache",
    "add_output_args", "add_tls_args", "setup_logging",
    "emit_report", "write_reports", "exit_code_from_report",
    "with_retry", "retry",
]
