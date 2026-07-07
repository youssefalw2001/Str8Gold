"""Extract candidate secrets from harvested text content.

Patterns here cast a broader net than SentinelScan's `secrets_module` because
the cryptographic layer downstream filters everything that isn't real.
Nothing here is treated as a finding on its own.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(slots=True)
class Candidate:
    kind: str
    value: str
    source: str
    context: str


# Solana private keys — 64 raw bytes base58-encoded = 87-88 chars
_SOL_B58 = re.compile(r"[1-9A-HJ-NP-Za-km-z]{87,88}")

# Solana keypair JSON array — exactly 64 comma-separated ints
_SOL_ARRAY = re.compile(r"\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]")

# EVM private key — 0x + 64 hex, not embedded in a longer hex string
_EVM_HEX = re.compile(r"(?<![a-fA-F0-9])(0x[a-fA-F0-9]{64})(?![a-fA-F0-9])")

# BIP39 mnemonic candidate — 12-24 short lowercase words. Broad by design;
# checksum validation downstream rejects everything that isn't a real seed.
_MNEMONIC = re.compile(r"\b(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}\b")

# Provider-specific API-key extraction — every match is verifiable live.
_HELIUS = re.compile(
    r"https?://[^\s\"']*helius[^\s\"']*[?&]api-key=([a-f0-9\-]{8,})"
)
_ALCHEMY = re.compile(
    r"https?://[^\s\"']*alchemy[^\s\"']*\.com/v2/([a-zA-Z0-9_\-]{20,})"
)
_INFURA = re.compile(
    r"https?://[^\s\"']*infura\.io/(?:v3|ws/v3)/([a-f0-9]{32})"
)
_QUICKNODE = re.compile(
    r"(https?://[\w\-]+\.(?:quiknode|quicknode)\.pro/[a-f0-9]{40,}/?)"
)
_MORALIS = re.compile(
    r"(?i)moralis[^'\"]{0,60}?['\"]([a-zA-Z0-9_\-]{60,})['\"]"
)
_ETHERSCAN = re.compile(
    r"(?i)etherscan.{0,60}?(?:apikey|api_key)[^\w]{1,4}['\"]?([A-Z0-9]{34})['\"]?"
)
_PEM = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{20,4096}?"
    r"-----END [A-Z ]*PRIVATE KEY-----"
)



def extract(url: str, content: str) -> list[Candidate]:
    seen: set[tuple[str, str]] = set()
    out: list[Candidate] = []

    def _push(kind: str, value: str, start: int, end: int) -> None:
        dedup = (kind, value[:32])
        if dedup in seen:
            return
        seen.add(dedup)
        s = max(0, start - 60)
        e = min(len(content), end + 60)
        out.append(Candidate(
            kind=kind, value=value, source=url,
            context=content[s:e].replace("\n", " ").replace("\r", " "),
        ))

    for m in _SOL_B58.finditer(content):
        _push("solana_b58", m.group(0), m.start(), m.end())
    for m in _SOL_ARRAY.finditer(content):
        _push("solana_array", m.group(0), m.start(), m.end())
    for m in _EVM_HEX.finditer(content):
        _push("evm_hex", m.group(1), m.start(), m.end())
    for m in _MNEMONIC.finditer(content):
        _push("mnemonic", m.group(0), m.start(), m.end())
    for m in _HELIUS.finditer(content):
        _push("apikey:helius", m.group(1), m.start(), m.end())
    for m in _ALCHEMY.finditer(content):
        _push("apikey:alchemy", m.group(1), m.start(), m.end())
    for m in _INFURA.finditer(content):
        _push("apikey:infura", m.group(1), m.start(), m.end())
    for m in _QUICKNODE.finditer(content):
        _push("apikey:quicknode", m.group(1), m.start(), m.end())
    for m in _MORALIS.finditer(content):
        _push("apikey:moralis", m.group(1), m.start(), m.end())
    for m in _ETHERSCAN.finditer(content):
        _push("apikey:etherscan", m.group(1), m.start(), m.end())
    for m in _PEM.finditer(content):
        _push("pem_private_key", m.group(0), m.start(), m.end())
    return out
