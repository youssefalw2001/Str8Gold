"""Collectors — surface-specific expanders."""
from __future__ import annotations

from meridian.collectors.base import Collector, CollectorResult
from meridian.collectors.pki import PKICollector
from meridian.collectors.whois_ import WhoisCollector
from meridian.collectors.http_ import HTTPCollector
from meridian.collectors.evm import EVMCollector
from meridian.collectors.solana import SolanaCollector

DEFAULT_COLLECTORS: list[type[Collector]] = [
    PKICollector,
    WhoisCollector,
    HTTPCollector,
    EVMCollector,
    SolanaCollector,
]

__all__ = [
    "Collector",
    "CollectorResult",
    "PKICollector",
    "WhoisCollector",
    "HTTPCollector",
    "EVMCollector",
    "SolanaCollector",
    "DEFAULT_COLLECTORS",
]
