"""Context filters to suppress well-known non-key hex values.

Any 256-bit integer in [1, n-1] is a valid `secp256k1` scalar, which means
every event-topic hash, storage slot, curve constant, and cache hash in a
production JS bundle satisfies the mathematical validity check. The
`crypto_valid` tier is honest but not by itself sufficient for `evm_hex`
without a context signal. This module suppresses the strongest false-
positive vectors by looking at the surrounding code.

Escape hatch: pass `strict_hex=False` (default) to enable filtering; set
`strict_hex=True` in `_classify` to disable it and see everything.
"""
from __future__ import annotations


# Strong signals that a 64-hex string is a constant, not a key.
# Ordered roughly by specificity (rare + distinctive first).
_NON_KEY_CONTEXT_MARKERS: tuple[str, ...] = (
    # JS BigInt wrapping — mathematical constants in libraries
    'BigInt("0x', "BigInt('0x",
    # Solidity / TypeScript integer boundaries
    "MaxInt256", "MinInt256", "MAX_UINT", "MIN_UINT",
    "MAX_INT", "MIN_INT",
    # Hash function calls / hash-typed variables
    "keccak256(", "keccak_256(", "sha256(", "sha3(", "sha3_256(",
    ".keccak", ".sha256", ".sha3",
    # EVM event topics + storage slots (naming conventions)
    "_TOPIC", "_SLOT", "_HASH", "_ROOT",
    "TOPIC =", "TOPIC=", "TOPIC:", "TOPIC =",
    "SLOT =", "SLOT=", "SLOT:", "STORAGE_SLOT",
    "EventTopic", "eventTopic", "event_topic",
    "TypeHash", "typeHash", "TYPEHASH", "DOMAIN_TYPEHASH", "PERMIT_TYPEHASH",
    "MERKLE_ROOT", "merkleRoot", "MerkleRoot",
    "checksum =", "checksum=", "checksum:", "CHECKSUM",
    # secp256k1 / curve library internals
    "secp256k1", "SECP256K1",
    "endo", "ENDO_BETA", "endoBeta",
    ".beta", "beta:", "beta =",
    "Gx:", "Gy:", "Gx =", "Gy =",
    "curve.n", "curve.p", "curve.a", "curve.b",
    "CURVE.n", "CURVE.p",
    # BLS / signature-scheme constants (also 64-hex)
    "BLS12", "BLS_",
    # IPFS / CIDv1 hex constants
    "ipfs://f", "ipfsHash",
    # EIP-712 domain separator hashes
    "DOMAIN_SEPARATOR", "domainSeparator",
    # Well-known bytes32 sentinels
    "bytes32(0x", "bytes32(uint256(",
)


def looks_like_non_key_hex(context: str) -> bool:
    """Return True when the surrounding context strongly suggests the
    64-hex match is a constant/hash, not a private key."""
    if not context:
        return False
    # Case-sensitive check first (fast, most markers are case-specific).
    for marker in _NON_KEY_CONTEXT_MARKERS:
        if marker in context:
            return True
    return False
