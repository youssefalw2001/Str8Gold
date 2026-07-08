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


# Well-known elliptic curve constants that pass scalar validation but are NOT
# private keys. These are public mathematical parameters embedded in every
# crypto library (noble-curves, elliptic, secp256k1-js, etc.)
_KNOWN_CURVE_CONSTANTS: frozenset[str] = frozenset({
    # --- secp256k1 ---
    "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",  # field prime p
    "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",  # curve order n
    "0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",  # generator Gx
    "0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",  # generator Gy
    "0x7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee",  # endomorphism beta
    "0x5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72",  # endomorphism lambda split
    "0x3086d221a7d46bcde86c90e49284eb15",  # GLV split k1
    "0xe4437ed6010e88286f547fa90abfe4c3",  # GLV split k2
    # --- Ed25519 / Curve25519 ---
    "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",  # field prime (2^255-19)
    "0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",  # curve order L
    "0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3",  # curve param d
    "0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a",  # generator Gx (base point x)
    "0x6666666666666666666666666666666666666666666666666666666666666658",  # generator Gy (base point y)
    # --- P-256 (secp256r1 / prime256v1) ---
    "0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff",  # field prime
    "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",  # curve order
    "0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",  # param b
    "0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",  # generator Gx
    "0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",  # generator Gy
    # --- P-384 (secp384r1) ---
    "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",  # field prime
    "0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",  # order
    # --- Ed25519 derived constants ---
    "0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0",  # sqrt(-1) mod p
    "0x547cdb7fb03e20f4d4b2ff66c2042858d0bce7f952d01b873b11e4d8b5f15f3d",  # sqrt(-1) related
    # --- Boundary / degenerate values commonly in test vectors ---
    "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",  # max 256-bit value
    "0x0000000000000000000000000000000000000000000000000000000000000001",  # scalar 1
    # --- Curve equation constants (p-2, p-3, etc.) ------------------------
    # These appear in curve arithmetic library implementations. Ed25519
    # and P-256 both need `p - 3` for the a-coefficient in short-Weierstrass form.
    "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec",  # Ed25519 p - 3
    "0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc",  # P-256 p - 3
    # --- Well-known EIP magic values --------------------------------------
    # EIP-6492: counterfactual signature magic bytes (last 32 bytes of a
    # 6492-wrapped signature). Appears verbatim in every viem / ethers
    # implementation.
    "0x6492649264926492649264926492649264926492649264926492649264926492",
    # viem / wagmi "uninitialized data" placeholder (used in Merkle proofs
    # and slot-default constants).
    "0x5792579257925792579257925792579257925792579257925792579257925792",
    # --- Ethereum RLP / trie sentinels -----------------------------------
    # keccak256(rlpEncode([])) — Ethereum's canonical empty-uncles hash.
    "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
    # keccak256(rlpEncode([[]])) — nested empty list hash, used in
    # transaction trie roots for empty blocks.
    "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
    # Empty trie root (keccak256 of empty RLP node).
    "0x000000000000000000000000000000000000000000000000000000000000dead",

    # --- BN254 / alt_bn128 (Ethereum precompile curve) ---
    # These appear in every ZK-proof library (snarkjs, circomlibjs, ethers BN128)
    # and in every site that does on-chain verification (Tornado Cash forks, mixers, ZK bridges)
    "0x8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa88c",  # BN254 modular inverse
    "0x4bda12f684bda12f684bda12f684bda12f684bda12f684bda12f684b8e38e23c",  # BN254 coefficient
    "0x534c328d23f234e6e2a413deca25caece4506144037c40314ecbd0b53d9dd262",  # BN254 Fp2 frobenius
    "0x7d3d4c80bc321d5b9f315cea7fd44c5d595d2fc0bf63b92dfff1044f17c6581",  # BN254 twist parameter
    "0xd35771193d94918a9ca34ccbb7b640dd86cd409542f8487d9fe6b745781eb49b",  # BN254 Fp6 frobenius
    "0xedadc6f64383dc1df7c4b2d51b54225406d36b641f5e41bbc52a56612a8c6d14",  # BN254 Fp12 coefficient
    "0xc75e0c32d5cb7c0fa9d0a54b12a0a6d5647ab046d686da6fdffc90fc201d71a3",  # BN254 curve param
    "0x29a6194691f91a73715209ef6512e576722830a201be2018a765e85a9ecee931",  # BN254 curve param
    "0x2f684bda12f684bda12f684bda12f684bda12f684bda12f684bda12f38e38d84",  # BN254 inverse variant
    "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffff93b",  # BN254 field prime variant
    "0x7a06534bb8bdb49fd5e9e6632722c2989467c1bfc8e8d978dfb425d2685c2573",  # BN254 GLV param
    "0x6484aa716545ca2cf3a70c3fa8fe337e0a3d21162f0d6299a7bf8192bfd2a76f",  # BN254 GLV param
    "0x3f8731abdd661adca08a5558f0f5d272e953d363cb6f0e5d405447c01a444533",  # BN254 SWU map param

})


def is_known_curve_constant(hex_key: str) -> bool:
    """Return True if the hex value is a well-known EC curve parameter."""
    normalized = hex_key.lower()
    if not normalized.startswith("0x"):
        normalized = "0x" + normalized
    return normalized in _KNOWN_CURVE_CONSTANTS
