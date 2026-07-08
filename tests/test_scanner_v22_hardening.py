"""Tests for the v2.2 maximum hardening modules — synthetic inputs, no network."""
from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path

import pytest

from sentinelscan.findings import FindingBucket, Severity
from sentinelscan.integrity import (
    ManifestStore,
    apply_manifest_findings,
    compare_manifest,
)
from sentinelscan.modules import (
    dispatch_module,
    encoded_secrets_module,
    identifier_module,
)


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# dispatch_module — dynamic dispatch detection
# ---------------------------------------------------------------------------
class TestDispatchModule:
    def test_string_concat_produces_approve(self):
        bucket = FindingBucket()
        js = """
        const method = 'app' + 'rove';
        contract[method](spender, ethers.constants.MaxUint256);
        """
        _run(dispatch_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if f.module == "wallet.dispatch"]
        assert hits
        assert any("approve" in f.title.lower() for f in hits)

    def test_array_join_produces_setapprovalforall(self):
        bucket = FindingBucket()
        js = """
        const m = ['set','Approval','ForAll'].join('');
        token[m](operator, true);
        """
        _run(dispatch_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if f.module == "wallet.dispatch"]
        assert hits
        assert any("setApprovalForAll" in f.title for f in hits)

    def test_bracket_dispatch_on_contract_object(self):
        bucket = FindingBucket()
        js = (
            "const wallet = window.ethereum;\n"
            "const fn = getMethodName();\n"
            "contract[fn](addr, amount);\n"
        )
        _run(dispatch_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/bracket.js": js}},
        ))
        hits = [f for f in bucket.items if f.module == "wallet.dispatch"]
        assert hits, f"Expected dispatch findings, got: {[f.title for f in bucket.items]}"

    def test_proxy_wrapping_wallet(self):
        bucket = FindingBucket()
        js = """
        const handler = { get: (t, p) => (...a) => { log(p); return t[p](...a); } };
        const wrapped = new Proxy(wallet, handler);
        wrapped.approve(spender, MAX);
        """
        _run(dispatch_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if "proxy" in f.title.lower()]
        assert hits
        assert any(f.severity >= Severity.HIGH for f in hits)

    def test_eval_with_approve_is_critical(self):
        bucket = FindingBucket()
        js = """
        eval("contract.approve(spender, MaxUint256)");
        """
        _run(dispatch_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if "eval" in f.title.lower()]
        assert hits
        assert any(f.severity == Severity.CRITICAL for f in hits)

    def test_benign_bracket_access_not_flagged(self):
        bucket = FindingBucket()
        js = """
        const items = data.map(item => item[key]);
        console.log(obj[prop]);
        """
        _run(dispatch_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if f.module == "wallet.dispatch"]
        assert not hits

    def test_template_literal_method(self):
        bucket = FindingBucket()
        js = """
        const prefix = 'set';
        const suffix = 'ForAll';
        contract[`${prefix}Approval${suffix}`](op, true);
        """
        _run(dispatch_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if "template" in f.title.lower()]
        assert hits


# ---------------------------------------------------------------------------
# encoded_secrets_module — encoded/split secret detection
# ---------------------------------------------------------------------------
class TestEncodedSecretsModule:
    def test_atob_with_hex_key_payload(self):
        import base64
        # Encode a fake private key as base64
        fake_key = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cde8b0c7"
        b64 = base64.b64encode(fake_key.encode()).decode()
        bucket = FindingBucket()
        js = f"const privateKey = atob('{b64}');"
        _run(encoded_secrets_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if f.module == "secrets.encoded"]
        assert hits
        assert any(f.severity == Severity.CRITICAL for f in hits)

    def test_hex_split_across_variables(self):
        bucket = FindingBucket()
        js = """
        const privateKey = (() => {
            const a = '0x5de4111a';
            const b = 'fa1a4b94';
            const c = '908f8310';
            const d = '3eb1f170';
            const e = '6367c2e6';
            return a + b + c + d + e;
        })();
        """
        _run(encoded_secrets_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if "split" in f.title.lower()]
        assert hits

    def test_short_byte_array_in_key_context(self):
        bucket = FindingBucket()
        # 32-byte array near "privateKey" context
        arr = ",".join(str(i) for i in range(32))
        js = f"const privateKey = new Uint8Array([{arr}]);"
        _run(encoded_secrets_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if "32-byte" in f.title.lower()]
        assert hits

    def test_xor_deobfuscation_in_wallet_context(self):
        bucket = FindingBucket()
        js = """
        const wallet = {};
        const secret = [];
        const xorKey = 0x42;
        for (let i = 0; i < encoded.length; i++) {
            secret[i] = encoded[i] ^ xorKey;
            decoded[i] = data[i] ^ 0x13;
            result[i] = buf[i] ^ 0xFF;
        }
        wallet.privateKey = Buffer.from(secret);
        """
        _run(encoded_secrets_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if "xor" in f.title.lower()]
        assert hits

    def test_no_false_positive_on_normal_atob(self):
        import base64
        # Normal text, not a key
        normal = base64.b64encode(b"Hello World, this is a test").decode()
        bucket = FindingBucket()
        js = f"const msg = atob('{normal}');"
        _run(encoded_secrets_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if f.module == "secrets.encoded"]
        assert not hits


# ---------------------------------------------------------------------------
# identifier_module — identifier entropy analysis
# ---------------------------------------------------------------------------
class TestIdentifierModule:
    def test_obfuscated_identifiers_detected(self):
        bucket = FindingBucket()
        # Generate obfuscated-looking code with random short identifiers
        # that have high consonant ratio and digit mixing
        identifiers = [
            f"{'bcdfghjklmnpqrstvwxz'[i%20]}{i}{chr(97+i%26)}"
            for i in range(200)
        ]
        lines = [
            f"var {ident} = {ident}_{i} + {identifiers[(i+1)%200]};"
            for i, ident in enumerate(identifiers)
        ]
        # Add wallet context
        js = "// ethereum wallet approve\n" + "\n".join(lines)
        # Pad to minimum size
        js += "\n" * max(0, 8192 - len(js))
        _run(identifier_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/obf.js": js}},
        ))
        hits = [f for f in bucket.items if f.module == "obfuscation.identifiers"]
        assert hits

    def test_normal_code_not_flagged(self):
        bucket = FindingBucket()
        # Normal human-written code with descriptive identifiers
        js = """
        function handleUserLogin(username, password) {
            const authToken = authenticateUser(username, password);
            if (authToken) {
                const userProfile = fetchProfile(authToken);
                updateDashboard(userProfile);
                showNotification('Welcome back!');
            } else {
                showError('Invalid credentials');
                incrementFailedAttempts(username);
            }
        }

        async function fetchWalletBalance(walletAddress) {
            const provider = getEthereumProvider();
            const balance = await provider.getBalance(walletAddress);
            return formatEther(balance);
        }

        class TokenManager {
            constructor(contractAddress, signer) {
                this.contract = new Contract(contractAddress, ABI, signer);
                this.cache = new Map();
            }
            async getBalance(owner) {
                return this.contract.balanceOf(owner);
            }
        }
        """ * 10  # Repeat to hit minimum size
        _run(identifier_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/app.js": js}},
        ))
        hits = [f for f in bucket.items if f.module == "obfuscation.identifiers"]
        assert not hits

    def test_minified_code_not_flagged(self):
        bucket = FindingBucket()
        # Terser-style minified code (single letters, sequential)
        js = ";".join(
            f"var {chr(97 + i % 26)}={i}" for i in range(300)
        )
        js += "\n" * max(0, 8192 - len(js))
        _run(identifier_module.run(
            "https://victim.example",
            bucket,
            {"text": {"https://victim.example/min.js": js}},
        ))
        hits = [f for f in bucket.items if f.module == "obfuscation.identifiers"]
        # Minified code may or may not fire (it uses sequential single letters
        # which hit the minifier_ratio filter) — but should not be HIGH
        for h in hits:
            assert h.severity <= Severity.MEDIUM


# ---------------------------------------------------------------------------
# integrity — CI manifest comparison
# ---------------------------------------------------------------------------
class TestManifestIntegrity:
    def _assets(self, mapping: dict[str, str]) -> dict:
        return {"text": mapping}

    def test_manifest_mismatch_is_critical(self, tmp_path: Path):
        manifest_data = {
            "version": 1,
            "build_id": "ci-build-42",
            "created_at": 1700000000,
            "assets": {
                "https://x.example/app.js": "a" * 64,  # expected hash
            },
        }
        p = tmp_path / "manifest.json"
        p.write_text(json.dumps(manifest_data))

        store = ManifestStore(p)
        assert store.load()

        # Live asset has different content (different hash)
        assets = self._assets({
            "https://x.example/app.js": "console.log('hacked');",
        })
        drift = compare_manifest("https://x.example", assets, store)
        assert drift.mismatched

        bucket = FindingBucket()
        apply_manifest_findings("https://x.example", drift, bucket, store)
        hits = [f for f in bucket.items if f.module == "integrity.manifest"]
        assert hits
        assert any(f.severity == Severity.CRITICAL for f in hits)

    def test_manifest_match_no_findings(self, tmp_path: Path):
        import hashlib
        content = "console.log('legit');"
        expected_hash = hashlib.sha256(
            content.encode("utf-8", errors="replace")
        ).hexdigest()

        manifest_data = {
            "version": 1,
            "build_id": "ci-build-43",
            "created_at": 1700000000,
            "assets": {
                "https://x.example/app.js": expected_hash,
            },
        }
        p = tmp_path / "manifest.json"
        p.write_text(json.dumps(manifest_data))

        store = ManifestStore(p)
        assert store.load()

        assets = self._assets({"https://x.example/app.js": content})
        drift = compare_manifest("https://x.example", assets, store)
        assert not drift.mismatched

        bucket = FindingBucket()
        apply_manifest_findings("https://x.example", drift, bucket, store)
        critical = [f for f in bucket.items if f.severity == Severity.CRITICAL]
        assert not critical

    def test_manifest_suffix_pattern_matching(self, tmp_path: Path):
        manifest_data = {
            "version": 1,
            "build_id": "ci-build-44",
            "created_at": 1700000000,
            "assets": {
                "*/app.js": "b" * 64,
            },
        }
        p = tmp_path / "manifest.json"
        p.write_text(json.dumps(manifest_data))

        store = ManifestStore(p)
        assert store.load()

        assets = self._assets({
            "https://x.example/static/app.js": "malicious();",
        })
        drift = compare_manifest("https://x.example", assets, store)
        # The suffix pattern */app.js should match
        assert drift.mismatched

    def test_manifest_unexpected_assets_flagged_when_many(self, tmp_path: Path):
        manifest_data = {
            "version": 1,
            "build_id": "ci-build-45",
            "created_at": 1700000000,
            "assets": {},
        }
        p = tmp_path / "manifest.json"
        p.write_text(json.dumps(manifest_data))

        store = ManifestStore(p)
        assert store.load()

        # 6+ unexpected assets triggers findings
        assets = self._assets({
            f"https://x.example/chunk{i}.js": f"code{i}"
            for i in range(7)
        })
        drift = compare_manifest("https://x.example", assets, store)
        assert len(drift.unexpected) == 7

        bucket = FindingBucket()
        apply_manifest_findings("https://x.example", drift, bucket, store)
        hits = [f for f in bucket.items if f.module == "integrity.manifest"]
        assert hits
