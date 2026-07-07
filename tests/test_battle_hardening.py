"""Regression tests for FPs found while battle-testing v2.1 on real sites."""
from __future__ import annotations

import asyncio

from sentinelscan.findings import FindingBucket, Severity
from sentinelscan.modules import intel_module, secrets_module


def _run(coro):
    return asyncio.run(coro)


def _fresh_intel_module():
    """Reset the intel module's memoized state for test isolation."""
    intel_module.reset_intel_cache()


class TestBattleHardening:
    """Regressions for false positives observed on real production sites."""

    def test_bip39_wordlist_checksum_not_flagged_as_key(self):
        """Every BIP39 language wordlist has a well-known SHA-256 checksum
        that gets embedded in @scure/bip39 bundles. These are 32-byte hex
        constants that the naive regex flags as private keys."""
        bucket = FindingBucket()
        js = (
            'const check="0x3c8acc1e7b08d8e76f9fda015ef48dc8c710a73c'
            'b7e0f77b2c18a9b5a7adde60";if(check!==r.b.check(e))'
            'throw Error("BIP39 Wordlist failed check");'
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert not any("ethereum_private_key" in f.title for f in bucket.items)

    def test_pyth_price_feed_id_not_flagged_as_key(self):
        """Public Pyth Network price feed IDs are 32-byte identifiers shipped
        to all clients — labelled `pythId:` in surrounding context."""
        bucket = FindingBucket()
        js = (
            '{id:"0xef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc'
            '0f4cfac8c280b56d",name:"SOL",pythId:"Crypto.SOL/USD"}'
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert not any("ethereum_private_key" in f.title for f in bucket.items)

    def test_ed25519_p_minus_3_not_flagged(self):
        """Ed25519 field prime minus 3 — used as the a-coefficient in some
        curve arithmetic paths. Should be caught by the KeyHunter curve
        constants allowlist."""
        bucket = FindingBucket()
        js = (
            'const a=BigInt("0x7fffffffffffffffffffffffffffffff'
            'ffffffffffffffffffffffffffffffec");'
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert not any("ethereum_private_key" in f.title for f in bucket.items)

    def test_eip_6492_magic_bytes_not_flagged(self):
        """EIP-6492 magic bytes appear at the end of every counterfactual
        signature — verbatim in every viem / ethers implementation."""
        bucket = FindingBucket()
        js = (
            'const eip6492Magic="0x6492649264926492649264926492649264'
            '926492649264926492649264926492";'
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert not any("ethereum_private_key" in f.title for f in bucket.items)

    def test_rlp_empty_uncles_hash_not_flagged(self):
        """Ethereum's canonical empty-uncles hash (keccak256 of empty RLP list)
        appears in every ethers.js block-header validation path."""
        bucket = FindingBucket()
        js = (
            'const emptyUncles="0x1dcc4de8dec75d7aab85b567b6ccd41a'
            'd312451b948a7413f0a142fd40d49347";'
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert not any("ethereum_private_key" in f.title for f in bucket.items)

    def test_seaport_conduit_key_not_flagged(self):
        """OpenSea Seaport conduit keys are 20-byte addresses right-padded
        with 12 bytes of zeros to make 32 bytes. Structure alone identifies
        them; my check rejects any 64-hex ending in 20+ zero chars."""
        bucket = FindingBucket()
        js = (
            'AlienswapConduitKey:{1:"0xb9f312a053a074bc69bbae4caa'
            '423d74b1301cc6000000000000000000000000"}'
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert not any("ethereum_private_key" in f.title for f in bucket.items)

    def test_bip340_tagged_hash_not_flagged_as_keypair(self):
        """Bitcoin BIP-340 Schnorr tag hashes are 64-byte values (two
        concatenated 32-byte hashes). They look like keypairs to the
        naive regex but have both `TAGGED_HASH` context and the
        first-half-equals-second-half signature."""
        bucket = FindingBucket()
        js = (
            't.TAGGED_HASH_PREFIXES={"BIP0340/challenge":r.from('
            '[123,181,45,122,159,239,88,50,62,177,191,122,64,125,'
            '179,130,210,243,242,216,27,177,34,79,73,254,81,143,109,'
            '72,211,124,123,181,45,122,159,239,88,50,62,177,191,122,'
            '64,125,179,130,210,243,242,216,27,177,34,79,73,254,81,'
            '143,109,72,211,124])};'
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert not any("solana_keypair_array" in f.title for f in bucket.items)


class TestIntelAllowlist:
    def test_legit_infrastructure_hosts_not_flagged(self):
        """Even if scam-sniffer / MEW / CryptoScamDB feeds list these hosts
        (because phishing URLs impersonate them), our allowlist filters
        them out before they can trigger findings."""
        _fresh_intel_module()
        bucket = FindingBucket()
        # Reference every category of legit infra
        js = """
        fetch('https://twitter.com/some_user');
        fetch('https://cdn.jsdelivr.net/npm/ethers');
        fetch('https://api.opensea.io/api/v1/asset/');
        fetch('https://cf-ipfs.com/ipfs/QmXxx');
        fetch('https://etherscan.io/tx/0xabc');
        fetch('https://gateway.pinata.cloud/ipfs/QmYyy');
        fetch('https://fp.io/collect');
        """
        _run(intel_module.run(
            "https://legit.example",
            bucket,
            {"text": {"https://legit.example/app.js": js}},
        ))
        # Absolutely no intel.host findings — every one of these is legit
        host_findings = [f for f in bucket.items if f.module == "intel.host"]
        assert not host_findings, (
            "Legit infrastructure hosts were flagged as phishing infra: "
            + ", ".join(f.title for f in host_findings)
        )
