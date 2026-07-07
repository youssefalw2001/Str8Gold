"""Web3-specific analysis: drainer signatures, malicious RPCs, phishing indicators."""
from __future__ import annotations

import re
from typing import Any

from ..config import DRAINER_JS_SIGNATURES, KNOWN_DRAINER_ADDRESSES, SUSPICIOUS_HOSTS
from ..findings import Finding, FindingBucket, Severity


_ETH_ADDR = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_SOL_ADDR = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")


def _compile_signatures() -> tuple[tuple[re.Pattern[str], str], ...]:
    compiled: list[tuple[re.Pattern[str], str]] = []
    for pat, desc in DRAINER_JS_SIGNATURES:
        try:
            compiled.append((re.compile(pat), desc))
        except re.error:
            continue
    return tuple(compiled)


_COMPILED_SIGS: tuple[tuple[re.Pattern[str], str], ...] = _compile_signatures()


def _severity_for_signature(desc: str) -> Severity:
    low = desc.lower()
    if any(w in low for w in ("obfusc", "eval", "atob", "dynamic", "runtime")):
        return Severity.HIGH
    if any(w in low for w in ("setapproval", "signalltransactions", "permit",
                              "mass", "drain")):
        return Severity.HIGH
    if any(w in low for w in ("enumeration", "reconnaissance", "hardcoded")):
        return Severity.MEDIUM
    return Severity.LOW


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    drainer_lower = {a.lower() for a in KNOWN_DRAINER_ADDRESSES}
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or not content:
            continue

        # 1) JS drainer / risky-pattern signatures
        for pattern, description in _COMPILED_SIGS:
            m = pattern.search(content)
            if not m:
                continue
            start = max(0, m.start() - 80)
            end = min(len(content), m.end() + 80)
            bucket.add(Finding(
                module="web3.signature",
                severity=_severity_for_signature(description),
                title=f"Web3 pattern: {description}",
                target=asset_url,
                detail=(
                    "Pattern present in client-shipped JS. Audit the calling context: "
                    "verify recipient, amount, and that the user is meaningfully "
                    "prompted before signing. This is a *signal*, not a verdict."
                ),
                evidence=content[start:end].replace("\n", " "),
            ))

        # 2) Known drainer sink addresses
        found_addrs = set(_ETH_ADDR.findall(content)) | set(_SOL_ADDR.findall(content))
        for addr in found_addrs:
            if addr.lower() in drainer_lower:
                bucket.add(Finding(
                    module="web3.address",
                    severity=Severity.CRITICAL,
                    title=f"Known drainer address in client bundle: {addr}",
                    target=asset_url,
                    detail="Address matches a curated list of drainer sinks.",
                    evidence=addr,
                    remediation=(
                        "Site is likely compromised. Take offline, rotate deploy "
                        "credentials, audit recent commits and CI artifacts."
                    ),
                ))

        # 3) Drainer-kit / phishing infrastructure hosts
        low = content.lower()
        for host in SUSPICIOUS_HOSTS:
            if host in low:
                bucket.add(Finding(
                    module="web3.host",
                    severity=Severity.CRITICAL,
                    title=f"Suspicious host referenced in bundle: {host}",
                    target=asset_url,
                    detail="Host appears on drainer / phishing infrastructure lists.",
                    evidence=host,
                    remediation=(
                        "Remove the reference, audit git history for injection, "
                        "rotate all credentials, and review CDN configuration."
                    ),
                ))

        # 4) Public RPC endpoints used from the client
        for pub_rpc in ("mainnet-beta.solana.com", "api.mainnet-beta.solana.com",
                        "mainnet.infura.io", "cloudflare-eth.com"):
            if pub_rpc in low:
                bucket.add(Finding(
                    module="web3.rpc",
                    severity=Severity.LOW,
                    title=f"Public RPC used from client: {pub_rpc}",
                    target=asset_url,
                    detail=(
                        "Public RPC endpoints throttle aggressively, leak query "
                        "patterns, and offer no MEV protection. Move to a private "
                        "RPC (Helius, Triton, QuickNode) behind a server proxy."
                    ),
                ))
                break
