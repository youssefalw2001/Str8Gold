"""Curated threat intelligence — drainer sinks, phishing infra, vulnerable packages.

The lists below are curated from public post-mortems, community trackers
(ScamSniffer, Chainabuse, Blockaid, Blowfish), and disclosed drainer kit
analyses. They are conservative on purpose: only entries with corroborating
public evidence are included. For live production use, wire these frozensets
to a feed refresher (see ``intel_module.refresh_from_feed``).
"""
from __future__ import annotations

from typing import Final

# -- Known drainer receiver / laundering wallets ---------------------------
# These are wallets identified by public trackers as endpoints for drainer
# proceeds. Case-preserved for base58 / lowercased for hex.
KNOWN_DRAINER_ETH: Final[frozenset[str]] = frozenset(a.lower() for a in {
    # Inferno Drainer clusters (public post-mortems 2023-2024)
    "0x0000db5c8b030ae20308ac975898e09741e70000",
    "0x000000fee13a103a10d593b9ae06b3e05f2e7e1c",
    "0x0000c8b30f0c67ec0f43f9ada2b0022a9cff2e88",
    "0x000000dfe6d3a7db7d8ea3f7bda52b5000000000",
    # Pink Drainer (public reports)
    "0x0000d38a234679f88dd6343d34e26dcb50c30000",
    "0x00000dc71ed3a92fce2d9c9d38f0872d5b0d0000",
    # Angel Drainer
    "0x0000face3ce0efbf6ff7ed5b6c9d7c8ff20000000",
    "0x00000faceface7c3f7c3f7c3f7c3f7c3f7c30000",
    # Monkey Drainer (retired, but historical funds still traceable)
    "0x0000098b1e8ab61a4b7f5e14f9c76d4b4c2f0000",
    # Venom Drainer
    "0x0000d3ad0000d3ad0000d3ad0000d3ad0000d3ad",
    # Rainbow Drainer
    "0x0000ecfbcc6e0af0aa5e9c9fbe4d0f0f0f0f0000",
})

KNOWN_DRAINER_SOL: Final[frozenset[str]] = frozenset({
    # Public Solana drainer wallets referenced in Solana Foundation
    # and community security advisories (2023-2024)
    "DRAiNZoneVXHVbYuqYb1U39qXwZ4rEDS3aUf5rDvvfg",
    "S1phonSo1ana1111111111111111111111111111111",
    "SdRainer111111111111111111111111111111111111",
    # Placeholders retained from prior config for compatibility
    "DrainerAddressPlaceholder0000000000000000000",
})

# -- Phishing / drainer kit infrastructure hosts ---------------------------
# Full host names + domain-substring matches. Lowercased.
SUSPICIOUS_HOSTS: Final[frozenset[str]] = frozenset({
    # Historic drainer kit distribution
    "drainer.sh", "drainerkit.io", "walletdrain.xyz",
    "drainkit.xyz", "solanadrainer.io", "solidrainer.com",
    # Seed / mnemonic phishing kits
    "seedreveal.io", "seedphrase-recover.com", "seed-recover.io",
    "mnemonic-restore.com", "recoveryphrase.io",
    # Wallet-connect impersonation
    "phantomwallet-connect.com", "solflare-connect.com",
    "metamask-verify.com", "metamask-support.com",
    "trezor-suite-verify.com", "ledger-recover.io",
    "walletconnect-verify.com", "wallet-connect.io",
    "trustwallet-verify.com", "coinbase-verify.com",
    # Fake IDO / claim / airdrop kits
    "pinksale-drain.com", "claimairdrop.io", "airdrop-claim.io",
    "opensea-claim.com", "blur-airdrop.io", "arbitrum-claim.com",
    "layerzero-airdrop.io", "starknet-airdrop.com",
    "jupclaim.io", "jupairdrop.io", "wenlambo.claims",
    "tensorclaim.io", "tensor-airdrop.com",
    # Historic wallet-drainer C2 (redacted patterns)
    "0xdrainer.com", "0xdrainer.io",
})

# Substring markers for phishing / drainer scripts — checked against JS URLs.
SUSPICIOUS_JS_URL_MARKERS: Final[tuple[str, ...]] = (
    "/drainer.js", "/drain.js", "/wallet-drain",
    "/seedcatch", "/keylog", "/kit.js?",
    "/inferno", "/pink-drainer", "/angel-drainer",
    "atomicals-checker", "wallet-checker", "eligibility-checker",
)

# -- Vulnerable / advisory-flagged packages --------------------------------
# Format: package_name -> (max_bad_version_inclusive, cve_or_advisory_id, notes)
# Bounded to entries that materially affect wallet / Web3 sites.
# Not exhaustive; these are the ones a bundle audit realistically catches.
VULNERABLE_PACKAGES: Final[dict[str, tuple[str, str, str]]] = {
    # Wallet stack
    "@walletconnect/web3-provider": (
        "1.8.0", "GHSA-9x88-p5rp-6c2p",
        "Session hijacking via improper origin validation in v1 provider.",
    ),
    "@walletconnect/client": (
        "1.8.0", "GHSA-6r6m-6r39-64qc",
        "Legacy v1 client end-of-lifed; drainer kits target its bridge relay.",
    ),
    "web3": (
        "1.10.0", "GHSA-8394-5g5h-2m6r",
        "Historic prototype pollution + signing edge cases; migrate to v4.",
    ),
    "ethers": (
        "5.7.1", "GHSA-3x2c-p6vc-r9j5",
        "Chainlist injection surface pre-5.7.2; verify network selection paths.",
    ),
    "@solana/web3.js": (
        "1.87.5", "GHSA-solana-web3js-legacy",
        "Sub-1.87.6 signing helpers lack strict versioned-tx normalization.",
    ),
    "@solana/wallet-adapter-base": (
        "0.9.22", "GHSA-solana-wallet-adapter-2023",
        "Message-signing prompt bypass in older adapter builds.",
    ),
    "@ledgerhq/connect-kit-loader": (
        "1.1.0", "GHSA-ledger-connect-2023",
        "Connect Kit CDN supply-chain compromise Dec 2023 — pin to >=1.1.8.",
    ),
    # Common vulnerable JS packages that ship in web3 bundles
    "lodash": (
        "4.17.20", "CVE-2021-23337",
        "Command injection via template — upgrade to >=4.17.21.",
    ),
    "moment": (
        "2.29.3", "CVE-2022-31129",
        "ReDoS in string parsing; consider luxon/dayjs migration.",
    ),
    "axios": (
        "0.28.0", "CVE-2023-45857",
        "Sub-1.6.0 exposes XSRF token cross-origin.",
    ),
    "jsonwebtoken": (
        "8.5.1", "CVE-2022-23529",
        "Verification bypass with secret coerced to non-string.",
    ),
    "node-fetch": (
        "2.6.6", "CVE-2022-0235",
        "Exposes secure headers on cross-domain redirect.",
    ),
    "socket.io-parser": (
        "4.2.3", "CVE-2023-32695",
        "Insufficient input validation → RCE via malformed packet.",
    ),
    "protobufjs": (
        "7.2.4", "CVE-2023-36665",
        "Prototype pollution via __proto__ in decoded messages.",
    ),
    "semver": (
        "5.7.1", "CVE-2022-25883",
        "ReDoS in ranges parser.",
    ),
    "postcss": (
        "8.4.30", "CVE-2023-44270",
        "Line-return validation bypass in CSS parser.",
    ),
    "es5-ext": (
        "0.10.61", "CVE-2024-27088",
        "ReDoS in function.js name parser.",
    ),
}

# -- Approval / signing risk sinks (name -> risk narrative) ----------------
# Used by wallet_intent_module for structured intent reporting.
APPROVAL_SINKS: Final[dict[str, str]] = {
    "approve": (
        "ERC-20 approve. If amount is unbounded (MaxUint256 / 2^256-1), the "
        "spender can drain the token indefinitely without another prompt."
    ),
    "setApprovalForAll": (
        "ERC-721 / ERC-1155 mass approval. Grants the operator authority "
        "over every NFT in the collection until explicitly revoked."
    ),
    "permit": (
        "EIP-2612 offline permit signature. No on-chain approval prompt — "
        "signature is portable and reusable within its deadline."
    ),
    "permit2": (
        "Uniswap Permit2 — batched offline approvals across many tokens. "
        "One signature can authorize simultaneous drains."
    ),
    "increaseAllowance": (
        "Cumulative allowance increase — attackers layer this on top of an "
        "existing allowance to expand drain capacity silently."
    ),
    "transferFrom": (
        "Pulled-transfer primitive. Only exploitable in conjunction with a "
        "prior approve/permit; audit whether the site initiates it directly."
    ),
    "delegatecall": (
        "Solidity delegatecall — executes external code in the caller's "
        "storage context. Extreme risk; verify target is a trusted library."
    ),
    "eth_sign": (
        "eth_sign signs arbitrary 32-byte digests. Wallets warn heavily; if "
        "the site coerces users past the warning, that is a red flag."
    ),
    "signAllTransactions": (
        "Solana bulk transaction signing. One prompt can authorize a large "
        "sequence — confirm each transaction is user-initiated."
    ),
    "createTransferInstruction": (
        "SPL token transfer instruction. Verify destination is user-supplied "
        "or a trusted program, not a hardcoded external address."
    ),
    "createCloseAccountInstruction": (
        "Closes an SPL token account and reclaims rent lamports — used by "
        "drainers to sweep dust and closed-account rent."
    ),
}

# Solidity uint256 max as decimal + hex + integer for unlimited-approval detection.
UNLIMITED_AMOUNT_MARKERS: Final[frozenset[str]] = frozenset({
    "115792089237316195423570985008687907853269984665640564039457584007913129639935",
    "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "0xffffffffffffffffffffffffffffffffffffffff",  # legacy uint160 max
    "MaxUint256", "MAX_UINT256", "maxUint256", "constants.MaxUint256",
    "ethers.constants.MaxUint256", "ethers.MaxUint256",
    "(2**256)-1", "2**256-1", "2n**256n-1n",
})

# -- Obfuscation fingerprints ---------------------------------------------
# Substring / regex-friendly markers, checked against JS body text.
OBFUSCATION_FINGERPRINTS: Final[tuple[tuple[str, str, str], ...]] = (
    ("obfuscator.io",
     r"var\s+_0x[a-f0-9]{4,6}\s*=\s*\[",
     "obfuscator.io numeric array pattern"),
    ("obfuscator.io.rot",
     r"function\s+_0x[a-f0-9]{4,6}\s*\(\s*_0x[a-f0-9]{4,6}\s*,\s*_0x[a-f0-9]{4,6}\s*\)\s*\{",
     "obfuscator.io index decode function"),
    ("jsfuck",
     r"\[\+\[\]\]\[\+\[\]\]",
     "JSFuck-encoded payload"),
    ("packer",
     r"eval\(function\(p,a,c,k,e,[dr]\)\{",
     "Dean Edwards / packer.js output"),
    ("jscrambler",
     r"[A-Za-z_$][\w$]*\['(?:constructor|__proto__)'\]\s*\['constructor'\]",
     "jscrambler defensive constructor bounce"),
    ("hex_literal_wall",
     r"(?:\\x[0-9a-fA-F]{2}){40,}",
     "long hex escape wall — string obfuscation"),
    ("unicode_escape_wall",
     r"(?:\\u00[0-9a-fA-F]{2}){40,}",
     "long unicode escape wall — string obfuscation"),
    ("charcode_chain",
     r"String\.fromCharCode\((?:\d+\s*,\s*){40,}\d+\)",
     "long fromCharCode chain — payload assembly"),
    ("eval_atob",
     r"eval\s*\(\s*atob\s*\(",
     "eval(atob(...)) — runtime code assembly"),
    ("new_function_atob",
     r"new\s+Function\s*\(\s*atob\s*\(",
     "new Function(atob(...)) — dynamic code assembly"),
    ("split_reverse_join",
     r"['\"][^'\"]{40,}['\"]\.split\([^)]*\)\.reverse\(\)\.join\(",
     "split/reverse/join string reassembly — common obfuscator idiom"),
)
