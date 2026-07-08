"""Encoded and split secret detection.

The standard secrets_module only catches credentials in their final assembled
form. Attackers bypass it trivially:

    const k = atob('NWRlNDExMWFmYTFh...');  // base64-encoded private key
    const a = '0x5de4111a'; const b = 'fa1a4b94'; const key = a + b + c;
    const half = [93,228,17,26,...];  // decimal byte array (only 32 ints)

This module detects the *assembly patterns* — not the final value, but the
act of constructing a secret at runtime from encoded or split parts:

1. atob() calls with base64 payloads that decode to hex/key-shaped data
2. String variable concatenation that assembles hex strings
3. Byte arrays (< 64 elements) that are later concatenated or used as keys
4. charCodeAt/fromCharCode loops that reconstruct strings
5. XOR/arithmetic deobfuscation patterns applied to arrays
"""
from __future__ import annotations

import base64
import re
from typing import Any

from ..findings import Finding, FindingBucket, Severity


# --- Pattern 1: atob() with suspicious base64 payload ----------------------
# Matches atob('...') where the base64 content decodes to hex or key material.
_ATOB_CALL = re.compile(
    r"atob\s*\(\s*['\"]([A-Za-z0-9+/=]{20,200})['\"]",
)

# --- Pattern 2: Hex string split across variables ---------------------------
# const a = '0x5de4'; const b = '111a'; ... a + b + c
_HEX_FRAGMENT_ASSIGN = re.compile(
    r"(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*['\"]"
    r"((?:0x)?[a-fA-F0-9]{4,32})['\"]",
)

# Concatenation of variables that were assigned hex fragments
_VAR_CONCAT = re.compile(
    r"([a-zA-Z_$][\w$]*)\s*(?:\+\s*([a-zA-Z_$][\w$]*)\s*){2,}",
)

# --- Pattern 3: Short byte arrays that assemble keys -----------------------
# Byte arrays of 32 elements (half a Solana keypair, or a full EVM key)
_SHORT_BYTE_ARRAY = re.compile(
    r"\[\s*(?:\d{1,3}\s*,\s*){31}\d{1,3}\s*\]",
)

# Two short arrays concatenated
_ARRAY_CONCAT = re.compile(
    r"(?:\.concat\s*\(\s*\[|"
    r"\[\s*\.\.\.\s*[a-zA-Z_$][\w$]*\s*,\s*\.\.\.\s*[a-zA-Z_$][\w$]*\s*\]|"
    r"Uint8Array\.from\s*\(\s*\[\s*\.\.\.[a-zA-Z_$][\w$]*)",
)

# --- Pattern 4: fromCharCode reconstruction --------------------------------
_FROMCHARCODE_ASSEMBLY = re.compile(
    r"String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){7,}\d+\s*\)",
)

# --- Pattern 5: XOR/arithmetic deobfuscation loop --------------------------
_XOR_DEOBFUSCATION = re.compile(
    r"(?:"
    r"[a-zA-Z_$][\w$]*\s*\[\s*[a-zA-Z_$][\w$]*\s*\]\s*\^\s*|"
    r"\^\s*(?:0x[a-fA-F0-9]{1,4}|\d{1,3})\s*[;,\]]"
    r")",
)

# --- Pattern 6: Buffer/Uint8Array from hex string --------------------------
_BUFFER_FROM_HEX = re.compile(
    r"(?:Buffer\.from|new\s+Uint8Array)\s*\(\s*"
    r"(?:[a-zA-Z_$][\w$]*\s*,\s*['\"]hex['\"]|"
    r"['\"][a-fA-F0-9]{40,}['\"]\.match)",
)

# --- Pattern 7: Reverse/split reassembly of hex strings --------------------
_REVERSE_ASSEMBLY = re.compile(
    r"['\"][a-fA-F0-9]{40,}['\"]\s*\.\s*(?:split|match)\s*\([^)]*\)\s*\.\s*reverse\s*\(",
)

# --- Pattern 8: Dynamic require/import of crypto modules -------------------
_DYNAMIC_CRYPTO_IMPORT = re.compile(
    r"(?:require|import)\s*\(\s*(?:"
    r"[a-zA-Z_$][\w$]*\s*\+|"
    r"`[^`]*\$\{[^}]+\}[^`]*`"
    r")\s*\)",
)


def _is_hex_shaped(data: bytes) -> bool:
    """Check if decoded base64 looks like a hex private key or secret."""
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        # Raw bytes — could be a binary key
        return 28 <= len(data) <= 64
    # Check if it decodes to hex
    stripped = text.strip()
    if stripped.startswith("0x"):
        stripped = stripped[2:]
    if len(stripped) >= 40 and all(c in "0123456789abcdefABCDEF" for c in stripped):
        return True
    # Check if it looks like a base58 Solana key
    if 80 <= len(stripped) <= 90 and all(
        c in "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        for c in stripped
    ):
        return True
    return False


def _context_snippet(content: str, start: int, end: int, radius: int = 120) -> str:
    a = max(0, start - radius)
    b = min(len(content), end + radius)
    return content[a:b].replace("\n", " ").replace("\r", " ")


def _has_key_context(content: str, start: int, end: int) -> bool:
    """Check if surrounding code has key/secret/wallet context markers."""
    ctx_start = max(0, start - 200)
    ctx_end = min(len(content), end + 200)
    window = content[ctx_start:ctx_end].lower()
    markers = (
        "private", "secret", "key", "wallet", "signer", "mnemonic",
        "seed", "keypair", "credential", "token", "auth",
        "decrypt", "derive", "sign", "account",
    )
    return any(m in window for m in markers)


def _is_anchor_idl_context(content: str, start: int, end: int) -> bool:
    """Check if the byte array is inside an Anchor IDL program constant.

    Anchor IDL definitions contain 32-byte arrays as program addresses,
    discriminators, and instruction constants. These are NOT secrets.
    """
    ctx_start = max(0, start - 300)
    ctx_end = min(len(content), end + 300)
    window = content[ctx_start:ctx_end]
    idl_markers = (
        '"kind":"const"', "'kind':'const'",
        '"kind":"account"', "'kind':'account'",
        '"kind":"program"', "'kind':'program'",
        "instruction", "discriminator", "programId",
        "IDL", "idl", "anchor",
        '"path":"token_program"', '"path":"system_program"',
        '"program":{', "program_id",
    )
    return any(m in window for m in idl_markers)


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    seen: set[tuple[str, str]] = set()

    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or len(content) < 100:
            continue

        # --- atob() with key-shaped payload ---
        for match in _ATOB_CALL.finditer(content):
            b64_payload = match.group(1)
            try:
                decoded = base64.b64decode(b64_payload + "==")  # pad generously
            except Exception:
                continue
            if not _is_hex_shaped(decoded):
                continue
            key = (asset_url, f"atob:{b64_payload[:20]}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="secrets.encoded",
                severity=Severity.CRITICAL,
                title="Base64-encoded secret decoded via atob()",
                target=asset_url,
                detail=(
                    "atob() is called with a base64 payload that decodes to "
                    "hex key material or a base58 private key. This is the "
                    "simplest evasion against regex-based secret detection."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Decode the base64 payload and check if it's a valid "
                    "private key. If so, rotate immediately — the secret is "
                    "trivially recoverable by anyone viewing the source."
                ),
            ))

        # --- Hex fragments assigned to variables near key context ---
        hex_vars: dict[str, str] = {}
        for match in _HEX_FRAGMENT_ASSIGN.finditer(content):
            var_name = match.group(1)
            hex_value = match.group(2)
            if _has_key_context(content, match.start(), match.end()):
                hex_vars[var_name] = hex_value

        # Check if hex vars are concatenated together
        if len(hex_vars) >= 3:
            # Look for concatenation of these variables
            total_hex_len = sum(
                len(v.replace("0x", "")) for v in hex_vars.values()
            )
            if total_hex_len >= 40:  # At least 20 bytes assembled
                key = (asset_url, f"hex_split:{list(hex_vars.keys())[0]}")
                if key not in seen:
                    seen.add(key)
                    var_names = ", ".join(list(hex_vars.keys())[:5])
                    bucket.add(Finding(
                        module="secrets.encoded",
                        severity=Severity.HIGH,
                        title="Hex string split across multiple variables",
                        target=asset_url,
                        detail=(
                            f"Variables [{var_names}] contain hex fragments that "
                            f"total {total_hex_len} hex characters when combined. "
                            "This pattern evades regex-based key detection by "
                            "never having the full key as a single literal."
                        ),
                        evidence=f"Fragments: {dict(list(hex_vars.items())[:4])}",
                        remediation=(
                            "Concatenate the fragments and validate as a private key. "
                            "If valid, rotate immediately."
                        ),
                    ))

        # --- Short byte arrays (32 elements) in key context ---
        for match in _SHORT_BYTE_ARRAY.finditer(content):
            if not _has_key_context(content, match.start(), match.end()):
                continue
            # v2.2.1: Skip Anchor IDL program constants
            if _is_anchor_idl_context(content, match.start(), match.end()):
                continue
            key = (asset_url, f"short_array:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="secrets.encoded",
                severity=Severity.HIGH,
                title="32-byte array in key/wallet context",
                target=asset_url,
                detail=(
                    "A 32-element byte array appears near key/wallet/signer code. "
                    "This is exactly the length of a private key (EVM) or half a "
                    "Solana keypair. Splitting a 64-byte keypair into two 32-byte "
                    "arrays bypasses the solana_keypair_array regex."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Check if this array (or its concatenation with another "
                    "32-byte array) forms a valid private key."
                ),
            ))

        # --- Array concatenation patterns ---
        for match in _ARRAY_CONCAT.finditer(content):
            if not _has_key_context(content, match.start(), match.end(), ):
                continue
            key = (asset_url, f"array_concat:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="secrets.encoded",
                severity=Severity.MEDIUM,
                title="Byte array concatenation in key context",
                target=asset_url,
                detail=(
                    "Arrays are concatenated (via .concat(), spread, or "
                    "Uint8Array.from) near wallet/key code. This is consistent "
                    "with runtime key assembly from split parts."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Trace the source arrays — if their combined length is "
                    "32 or 64 bytes, they likely form a private key."
                ),
            ))

        # --- fromCharCode reconstruction ---
        for match in _FROMCHARCODE_ASSEMBLY.finditer(content):
            if not _has_key_context(content, match.start(), match.end()):
                continue
            key = (asset_url, f"charcode:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="secrets.encoded",
                severity=Severity.HIGH,
                title="String.fromCharCode assembles value in key context",
                target=asset_url,
                detail=(
                    "String.fromCharCode() with 8+ arguments appears near "
                    "key/secret code. This reconstructs a string character "
                    "by character — invisible to pattern matching."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Evaluate the fromCharCode arguments to see the assembled "
                    "string. If it's a key or API credential, rotate immediately."
                ),
            ))

        # --- XOR deobfuscation loops ---
        xor_hits = list(_XOR_DEOBFUSCATION.finditer(content))
        if len(xor_hits) >= 3 and _has_key_context(
            content, xor_hits[0].start(), xor_hits[-1].end()
        ):
            key = (asset_url, f"xor:{xor_hits[0].start()}")
            if key not in seen:
                seen.add(key)
                bucket.add(Finding(
                    module="secrets.encoded",
                    severity=Severity.HIGH,
                    title="XOR deobfuscation pattern near key context",
                    target=asset_url,
                    detail=(
                        f"{len(xor_hits)} XOR operations detected near "
                        "key/secret/wallet code. XOR loops are a common "
                        "technique to hide secrets from static analysis — "
                        "the key only exists in its plaintext form at runtime."
                    ),
                    evidence=_context_snippet(
                        content, xor_hits[0].start(), xor_hits[-1].end()
                    ),
                    remediation=(
                        "Extract the XOR key and apply it to the data array "
                        "to recover the plaintext secret."
                    ),
                ))

        # --- Buffer.from(hex_string, 'hex') ---
        for match in _BUFFER_FROM_HEX.finditer(content):
            if not _has_key_context(content, match.start(), match.end()):
                continue
            key = (asset_url, f"buffer_hex:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="secrets.encoded",
                severity=Severity.MEDIUM,
                title="Buffer.from() with hex encoding in key context",
                target=asset_url,
                detail=(
                    "Buffer.from(data, 'hex') or Uint8Array construction from "
                    "hex string near key/wallet code. The hex string may be a "
                    "private key stored as raw hex without the 0x prefix."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Extract the hex string and validate as a private key."
                ),
            ))

        # --- Reverse/split reassembly ---
        for match in _REVERSE_ASSEMBLY.finditer(content):
            key = (asset_url, f"reverse:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="secrets.encoded",
                severity=Severity.MEDIUM,
                title="Hex string reversed/split for reassembly",
                target=asset_url,
                detail=(
                    "A long hex string is split and reversed before use. "
                    "This is an obfuscation technique — the string is stored "
                    "backwards so regex patterns won't match its true value."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Reverse the string and check if it forms a valid "
                    "private key or secret."
                ),
            ))
