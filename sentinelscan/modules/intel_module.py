"""Threat intelligence enrichment.

Cross-references the addresses, hosts, and script URLs found in a target's
bundle against curated threat-intel data. This is where "signal" turns into
"verdict": a random 0x... in the code is noise, a match against a Pink
Drainer sink is a smoking gun.

The intel database lives in ``sentinelscan.intel_data`` and can be refreshed
from live feeds by calling ``refresh_from_feed`` with a JSON payload
conforming to the schema at the top of that module.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from ..findings import Finding, FindingBucket, Severity
from ..intel_allowlist import LEGIT_INFRASTRUCTURE_HOSTS
from ..intel_data import (
    KNOWN_DRAINER_ETH,
    KNOWN_DRAINER_SOL,
    SUSPICIOUS_HOSTS,
    SUSPICIOUS_JS_URL_MARKERS,
)
from ..intel_feed import load_cached_intel


# Lazy-loaded merged intel (static frozensets + refreshed feed on disk).
_MERGED_ETH: frozenset[str] | None = None
_MERGED_SOL: frozenset[str] | None = None
_MERGED_HOSTS: frozenset[str] | None = None


def _load_merged() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    global _MERGED_ETH, _MERGED_SOL, _MERGED_HOSTS
    if _MERGED_ETH is not None:
        return _MERGED_ETH, _MERGED_SOL, _MERGED_HOSTS  # type: ignore[return-value]
    eth = set(KNOWN_DRAINER_ETH)
    sol = set(KNOWN_DRAINER_SOL)
    hosts = set(SUSPICIOUS_HOSTS)
    cached = load_cached_intel()
    if cached is not None:
        eth |= cached.eth_addresses
        sol |= cached.sol_addresses
        hosts |= cached.hosts
    # Filter out well-known legitimate infrastructure hosts even if a feed
    # listed them — feeds sometimes include phishing URLs like
    # `https://twitter.com/scammer` which our normalizer reduces to the bare
    # domain. Applying the allowlist here prevents that noise from ever
    # reaching a Finding.
    hosts -= LEGIT_INFRASTRUCTURE_HOSTS
    _MERGED_ETH = frozenset(eth)
    _MERGED_SOL = frozenset(sol)
    _MERGED_HOSTS = frozenset(hosts)
    return _MERGED_ETH, _MERGED_SOL, _MERGED_HOSTS


def reset_intel_cache() -> None:
    """Force a reload of the merged intel database on next scan."""
    global _MERGED_ETH, _MERGED_SOL, _MERGED_HOSTS
    _MERGED_ETH = _MERGED_SOL = _MERGED_HOSTS = None


_ETH_ADDR = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
# Solana pubkey: base58, 32-44 chars, but base58 is broad; require the string
# to be surrounded by non-b58 chars and reject common English words masquerading
# as base58 by demanding an uppercase letter somewhere.
_SOL_ADDR = re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{32,44}(?![1-9A-HJ-NP-Za-km-z])")
# Hostname-shaped tokens. Extract from bundle content once, then set-intersect
# against the threat-intel host set. This turns a 259k * N substring scan
# into a single regex pass + one hash lookup per candidate.
_HOSTNAME_TOKEN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.){1,4}"
    r"[a-z]{2,24}\b"
)


def _plausible_sol_pubkey(candidate: str) -> bool:
    if len(candidate) < 32 or len(candidate) > 44:
        return False
    has_upper = any(c.isupper() for c in candidate)
    has_digit = any(c.isdigit() for c in candidate)
    # Reject obviously-english tokens like "TransactionSignatureAndMoreLongText"
    # (they look base58-ish but almost never carry both a digit and an upper).
    return has_upper and has_digit


def _iter_urls_in(text: str) -> list[str]:
    return re.findall(r"https?://[^\s'\"<>()`]+", text)


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    target_host = (urlparse(target).hostname or "").lower()
    drainer_eth, drainer_sol, suspicious_hosts = _load_merged()

    reported_addrs: set[str] = set()
    reported_hosts: set[str] = set()
    reported_markers: set[tuple[str, str]] = set()

    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or not content:
            continue

        # 1) Ethereum drainer sinks
        for match in _ETH_ADDR.findall(content):
            low = match.lower()
            if low in drainer_eth and low not in reported_addrs:
                reported_addrs.add(low)
                bucket.add(Finding(
                    module="intel.drainer",
                    severity=Severity.CRITICAL,
                    title=f"Known drainer wallet in bundle: {match}",
                    target=asset_url,
                    detail=(
                        "Address matches a curated list of drainer receiver / "
                        "laundering wallets tied to Inferno, Pink, Angel, Monkey, "
                        "Venom, or Rainbow drainer clusters."
                    ),
                    evidence=match,
                    remediation=(
                        "This is a compromise indicator, not a warning. Take the "
                        "deployment offline, revoke deploy credentials, audit CI "
                        "artifacts and recent commits, rotate all secrets, and "
                        "check whether users signed transactions with the address."
                    ),
                    references=(
                        "https://scamsniffer.io",
                        "https://www.chainabuse.com",
                    ),
                ))

        # 2) Solana drainer sinks
        for candidate in _SOL_ADDR.findall(content):
            if not _plausible_sol_pubkey(candidate):
                continue
            if candidate in drainer_sol and candidate not in reported_addrs:
                reported_addrs.add(candidate)
                bucket.add(Finding(
                    module="intel.drainer",
                    severity=Severity.CRITICAL,
                    title=f"Known drainer wallet (Solana) in bundle: {candidate}",
                    target=asset_url,
                    detail="Solana pubkey matches curated drainer-address list.",
                    evidence=candidate,
                    remediation=(
                        "Same posture as Ethereum drainer detection — assume "
                        "compromise, rotate everything, audit CI, notify users."
                    ),
                ))

        # 3) Phishing / drainer-kit infra hosts referenced anywhere in the bundle.
        # Extract hostname-shaped tokens once, then set-intersect. This is O(N)
        # in content size instead of O(N * |suspicious_hosts|), which matters
        # once the threat-intel cache grows past a few thousand entries.
        low_content = content.lower()
        candidate_hosts = set(_HOSTNAME_TOKEN.findall(low_content))
        matched_hosts = candidate_hosts & suspicious_hosts
        for host in matched_hosts:
            if host not in reported_hosts:
                reported_hosts.add(host)
                bucket.add(Finding(
                    module="intel.host",
                    severity=Severity.CRITICAL,
                    title=f"Phishing / drainer infra reference: {host}",
                    target=asset_url,
                    detail=(
                        "Host appears on curated phishing / drainer-kit "
                        "infrastructure lists (seed recovery scams, wallet "
                        "verification impersonation, fake airdrop claim sites)."
                    ),
                    evidence=host,
                    remediation=(
                        "Remove the reference immediately, audit commit history, "
                        "rotate credentials, notify users if signatures were "
                        "requested during the exposure window."
                    ),
                ))

        # 4) Suspicious JS URL markers (drainer script paths)
        for url in _iter_urls_in(content):
            low_url = url.lower()
            for marker in SUSPICIOUS_JS_URL_MARKERS:
                key = (asset_url, marker)
                if marker in low_url and key not in reported_markers:
                    reported_markers.add(key)
                    bucket.add(Finding(
                        module="intel.script",
                        severity=Severity.CRITICAL,
                        title=f"Suspicious script URL fingerprint: {marker}",
                        target=asset_url,
                        detail=f"Referenced URL matches drainer-kit path fingerprint: {url}",
                        evidence=url,
                        remediation=(
                            "Confirm this script's origin and remove it. If it "
                            "wasn't added intentionally, treat the site as "
                            "compromised."
                        ),
                    ))

        # 5) Third-party asset hygiene — surface *what* the bundle pulls in
        # from external origins so operators can decide whether they trust it.
        if target_host and asset_url:
            parsed = urlparse(asset_url.split("#")[0])
            asset_host = (parsed.hostname or "").lower()
            if (asset_host and asset_host != target_host
                    and asset_host not in reported_hosts):
                # Only report external hosts that carry executable JS
                if asset_url.endswith(".js") or ".js?" in asset_url:
                    reported_hosts.add(asset_host)
                    bucket.add(Finding(
                        module="intel.third_party",
                        severity=Severity.INFO,
                        title=f"Third-party JS origin loaded: {asset_host}",
                        target=asset_url,
                        detail=(
                            f"Executable JavaScript is fetched from {asset_host}, "
                            f"which differs from the primary origin {target_host}. "
                            "Every such origin is a supply-chain dependency."
                        ),
                        remediation=(
                            "Prefer self-hosting critical bundles. If cross-origin "
                            "loading is required, pin with Subresource Integrity "
                            "and monitor the target's certificate + CNAME chain."
                        ),
                    ))
