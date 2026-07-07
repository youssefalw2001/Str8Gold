#!/usr/bin/env python3
"""KeyHunter crypto self-test — runnable as a script or via CI.

Validates the cryptographic layer against known public test vectors:
- Anvil #0 EVM key -> EIP-55 checksum matches eth_utils
- BIP39 canonical test mnemonic -> derives to standard first address
- Fresh Solana keypair -> round-trips both base58 and array-form
- Junk inputs (bad hex, zero key, non-BIP39 English text, wrong-length
  base58, embedded hex) all correctly rejected

Exit code 0 on success, 1 on any assertion failure.
"""
from __future__ import annotations

import asyncio
import pathlib
import sys

import base58
import nacl.signing

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT))

from keyhunter.candidates import extract  # noqa: E402
from keyhunter.crypto_check import (  # noqa: E402
    is_known_test_evm_key,
    validate_evm_private_key,
    validate_mnemonic,
    validate_solana_base58_key,
    validate_solana_keypair_array,
)
from keyhunter.cli import _classify  # noqa: E402


def _bar() -> None:
    print("-" * 72)


def test_solana_base58_roundtrip() -> None:
    sk = nacl.signing.SigningKey.generate()
    kp = sk.encode() + sk.verify_key.encode()
    b58 = base58.b58encode(kp).decode()
    ok, addr = validate_solana_base58_key(b58)
    assert ok, "fresh keypair should validate"
    assert addr == base58.b58encode(sk.verify_key.encode()).decode()
    print(f"  solana_b58 roundtrip     OK  addr={addr[:8]}...{addr[-4:]}")


def test_solana_base58_garbage() -> None:
    ok, _ = validate_solana_base58_key("1" * 88)
    assert not ok, "88-char base58 that isn't a real keypair should reject"
    print("  solana_b58 garbage       OK  (rejected)")


def test_solana_array_roundtrip() -> None:
    sk = nacl.signing.SigningKey.generate()
    kp = sk.encode() + sk.verify_key.encode()
    arr = "[" + ",".join(str(b) for b in kp) + "]"
    ok, addr = validate_solana_keypair_array(arr)
    assert ok
    assert addr == base58.b58encode(sk.verify_key.encode()).decode()
    print(f"  solana_array roundtrip   OK  addr={addr[:8]}...{addr[-4:]}")


def test_solana_array_garbage() -> None:
    ok, _ = validate_solana_keypair_array("[" + ",".join(["1"] * 64) + "]")
    assert not ok
    print("  solana_array garbage     OK  (rejected)")


def test_evm_anvil_zero() -> None:
    key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    ok, addr = validate_evm_private_key(key)
    assert ok
    # Cross-check against eth_utils when available for battle-tested EIP-55.
    try:
        from eth_utils import to_checksum_address
        expected = to_checksum_address("0x" + "f39fd6e51aad88f6f4ce6ab8827279cfffb92266")
        assert addr == expected, f"got {addr}, eth_utils says {expected}"
    except ImportError:
        pass
    assert is_known_test_evm_key(key)
    print(f"  evm_hex anvil#0          OK  addr={addr}")


def test_evm_bad_hex() -> None:
    ok, _ = validate_evm_private_key("0x" + "z" * 64)
    assert not ok
    print("  evm_hex bad hex          OK  (rejected)")


def test_evm_zero_key() -> None:
    ok, _ = validate_evm_private_key("0x" + "00" * 32)
    assert not ok, "zero key is not in [1, n-1]"
    print("  evm_hex zero key         OK  (rejected)")


def test_bip39_canonical_vector() -> None:
    phrase = "abandon " * 11 + "about"
    ok, seed, is_test = validate_mnemonic(phrase)
    assert ok and is_test
    assert seed and len(seed) == 128  # 64 bytes = 128 hex chars
    print("  bip39 canonical test     OK  (flagged as test_vector)")


def test_bip39_english_junk() -> None:
    ok, _, _ = validate_mnemonic(
        "the cat sat on the mat and the dog ran away today"
    )
    assert not ok, "English sentence should fail BIP39 checksum"
    print("  bip39 english junk       OK  (rejected)")


def test_extract_and_classify_pipeline() -> None:
    sk = nacl.signing.SigningKey.generate()
    kp = sk.encode() + sk.verify_key.encode()
    b58 = base58.b58encode(kp).decode()
    arr = "[" + ",".join(str(b) for b in kp) + "]"
    anvil0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    mnemonic_seed = "abandon " * 11 + "about"
    synth = f"""
    const CONFIG = {{
        helius: "https://mainnet.helius-rpc.com/?api-key=aaaaaaaa-1234-5678-9abc-def012345678",
        key: "{anvil0}",
        seed: "{mnemonic_seed}",
        solB58: "{b58}",
        solArr: {arr},
    }};
    """
    candidates = extract("test://synth.js", synth)
    assert candidates, "extractor should surface candidates"

    async def _run():
        import aiohttp
        async with aiohttp.ClientSession() as s:
            out = []
            for c in candidates:
                leak = await _classify(
                    c, s,
                    do_onchain=False, sol_rpc="", eth_rpc="",
                    probe_apikeys=False,
                )
                if leak:
                    out.append(leak)
            return out

    leaks = asyncio.run(_run())
    by_conf = {}
    for l in leaks:
        by_conf[l.confidence] = by_conf.get(l.confidence, 0) + 1
    assert "crypto_valid" in by_conf, by_conf
    assert "test_vector" in by_conf, by_conf
    assert "pattern" in by_conf, by_conf
    print(f"  pipeline end-to-end      OK  {dict(sorted(by_conf.items()))}")


def test_evm_hex_context_filter() -> None:
    """False-positive regression: event topics, storage slots, curve
    constants, MinInt/MaxInt boundaries must not surface at crypto_valid.

    Every 256-bit integer is a valid secp256k1 scalar. Without context
    filtering, every 64-hex constant in a bundle would false-positive.
    """
    adversarial = """
    // Uniswap V2 Transfer event topic (real, public, well-known)
    const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
    // EIP-1967 implementation storage slot (real Ethereum standard)
    const IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
    // secp256k1 endomorphism beta (real curve constant)
    const beta = BigInt("0x7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28718fd1ee");
    // Solidity MaxInt256 boundary
    const MaxInt256 = BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    """
    cands = extract("test://adversarial", adversarial)
    assert cands, "extractor should still surface the candidates"

    async def _run():
        import aiohttp
        async with aiohttp.ClientSession() as s:
            out = []
            for c in cands:
                leak = await _classify(
                    c, s,
                    do_onchain=False, sol_rpc="", eth_rpc="",
                    probe_apikeys=False,
                )
                if leak:
                    out.append(leak)
            return out

    leaks = asyncio.run(_run())
    assert not leaks, (
        f"context filter must suppress non-key hex constants; got "
        f"{[(l.kind, l.confidence, l.value_preview) for l in leaks]}"
    )
    print(f"  evm_hex context filter   OK  ({len(cands)} candidates -> 0 leaks)")


def main() -> int:
    _bar()
    print("KeyHunter crypto self-test")
    _bar()
    tests = [
        test_solana_base58_roundtrip,
        test_solana_base58_garbage,
        test_solana_array_roundtrip,
        test_solana_array_garbage,
        test_evm_anvil_zero,
        test_evm_bad_hex,
        test_evm_zero_key,
        test_bip39_canonical_vector,
        test_bip39_english_junk,
        test_extract_and_classify_pipeline,
        test_evm_hex_context_filter,
    ]
    failures = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            print(f"  {t.__name__:24s} FAIL  {e}")
            failures += 1
    _bar()
    if failures:
        print(f"FAIL: {failures}/{len(tests)}")
        return 1
    print(f"PASS: {len(tests)}/{len(tests)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
