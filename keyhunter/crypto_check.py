"""Cryptographic validation for candidate secrets.

Every candidate is put through real math before it counts as a finding:
- Solana keypair: base58 decode, ed25519 pubkey derivation must equal the
  claimed pubkey embedded in the second half of the 64-byte payload.
- EVM private key: must be a valid secp256k1 scalar in [1, n-1]; derived
  address is returned so an on-chain check can confirm activity.
- BIP39 mnemonic: full wordlist + checksum validation via the standard
  BIP39 spec (via the `mnemonic` package).
"""
from __future__ import annotations

import base58
import nacl.exceptions
import nacl.signing
from Crypto.Hash import keccak
from mnemonic import Mnemonic

try:
    import coincurve

    _HAS_COINCURVE = True
except ImportError:  # pragma: no cover
    _HAS_COINCURVE = False

_BIP39 = Mnemonic("english")

# secp256k1 curve order — private keys must be in [1, n-1]
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Publicly-known test mnemonics — technically valid BIP39 but drained instantly
# whenever they hit a real chain. Flag them but distinct from unique leaks.
_KNOWN_TEST_MNEMONICS: frozenset[str] = frozenset({
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about",
    "test test test test test test test test test test test junk",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
})

# Well-known development EVM keys (Anvil / Hardhat / Foundry test accounts).
_KNOWN_TEST_EVM_KEYS: frozenset[str] = frozenset({
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cde8b0c7",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
})


def _keccak256(data: bytes) -> bytes:
    k = keccak.new(digest_bits=256)
    k.update(data)
    return k.digest()


def _to_checksum_address(addr20: bytes) -> str:
    """EIP-55 checksum encoding of a 20-byte address."""
    lower = addr20.hex()
    h = _keccak256(lower.encode()).hex()
    out = ["0x"]
    for i, c in enumerate(lower):
        if c in "0123456789":
            out.append(c)
        else:
            out.append(c.upper() if int(h[i], 16) >= 8 else c)
    return "".join(out)



def validate_solana_base58_key(candidate: str) -> tuple[bool, str | None]:
    """Return (is_valid, address_if_valid). Address is base58 pubkey."""
    try:
        raw = base58.b58decode(candidate)
    except ValueError:
        return False, None
    if len(raw) != 64:
        return False, None
    priv, claimed_pub = raw[:32], raw[32:]
    try:
        derived_pub = nacl.signing.SigningKey(priv).verify_key.encode()
    except (nacl.exceptions.CryptoError, ValueError, TypeError):
        return False, None
    if derived_pub != claimed_pub:
        return False, None
    return True, base58.b58encode(claimed_pub).decode()


def validate_solana_keypair_array(candidate: str) -> tuple[bool, str | None]:
    """Candidate is a JSON-like string '[n,n,...]' of 64 ints in [0,255]."""
    try:
        nums = [int(x.strip()) for x in candidate.strip("[]").split(",")]
    except ValueError:
        return False, None
    if len(nums) != 64 or not all(0 <= n <= 255 for n in nums):
        return False, None
    raw = bytes(nums)
    priv, claimed_pub = raw[:32], raw[32:]
    try:
        derived = nacl.signing.SigningKey(priv).verify_key.encode()
    except (nacl.exceptions.CryptoError, ValueError, TypeError):
        return False, None
    if derived != claimed_pub:
        return False, None
    return True, base58.b58encode(claimed_pub).decode()



def validate_evm_private_key(hex_key: str) -> tuple[bool, str | None]:
    """Return (is_valid, EIP-55 address_if_valid)."""
    if not _HAS_COINCURVE:
        return False, None
    body = hex_key[2:] if hex_key.startswith(("0x", "0X")) else hex_key
    if len(body) != 64:
        return False, None
    try:
        k_int = int(body, 16)
    except ValueError:
        return False, None
    if not (1 <= k_int < _SECP256K1_N):
        return False, None
    try:
        priv = coincurve.PrivateKey.from_int(k_int)
        pub_xy = priv.public_key.format(compressed=False)[1:]  # strip 0x04 tag
    except Exception:
        return False, None
    addr20 = _keccak256(pub_xy)[-20:]
    return True, _to_checksum_address(addr20)


def validate_mnemonic(phrase: str) -> tuple[bool, str | None, bool]:
    """Return (checksum_valid, seed_hex, is_known_test_vector)."""
    normalized = " ".join(phrase.split()).lower()
    if len(normalized.split()) not in (12, 15, 18, 21, 24):
        return False, None, False
    try:
        if not _BIP39.check(normalized):
            return False, None, False
    except Exception:
        return False, None, False
    seed_hex = _BIP39.to_seed(normalized).hex()
    return True, seed_hex, normalized in _KNOWN_TEST_MNEMONICS


def is_known_test_evm_key(hex_key: str) -> bool:
    return hex_key.lower() in _KNOWN_TEST_EVM_KEYS
