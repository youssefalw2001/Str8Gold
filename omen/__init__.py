"""omen - Smart contract rugpull / honeypot / clone detector.

Given a deployed contract address + chain, omen answers three questions:

  1. Is this contract's bytecode a known rugpull family?
     Fingerprints the deployed bytecode against a curated registry of
     known-bad templates and their variants. Fingerprint hashes the
     function-selector table (order-independent), not the raw bytes, so
     recompiled clones with different constants still match.

  2. Does the bytecode contain rug patterns?
     Static pattern detectors:
       - hidden mint (mint selector present with no cap)
       - transfer blocklist (SLOAD on mapping before transfer path)
       - admin-only transfer (transferFrom gated by owner check)
       - selling disable (caller-vs-DEX-router discrimination)
       - fee/tax setter (settable fee > 20%)
       - upgradeable proxy (DELEGATECALL + EIP-1967 slot)
       - emergency-withdraw (withdraw() selector on token contract)
       - pause switch (pause() + paused() gate on transfers)

  3. Is ownership still active?
     Live eth_call against owner() / getOwner() / admin() to see if
     ownership was renounced (0x0000...0000) or is still active.

Supported chains via JSON-RPC (defaults, override via --rpc-url):
  ethereum (1), bsc (56), polygon (137), arbitrum (42161),
  optimism (10), base (8453), avalanche (43114), fantom (250),
  linea (59144), scroll (534352)

Solana programs are BPF, not EVM — omen prints a note and defers to
meridian for Solana attribution. A BPF disassembler is out of scope
here (LLVM dependency).
"""
from __future__ import annotations

__version__ = "1.0.0"
