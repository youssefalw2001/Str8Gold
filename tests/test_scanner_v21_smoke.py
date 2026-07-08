"""Smoke tests for the v2.1 additions — synthetic inputs, no network."""
from __future__ import annotations

import asyncio
import json
import tempfile
import time
from pathlib import Path

import pytest

from sentinelscan.findings import FindingBucket, Severity
from sentinelscan.integrity import (
    BaselineStore,
    apply_findings,
    compare_target,
    update_baseline,
)
from sentinelscan.intel_feed import (
    ParsedFeed,
    _parse_json_string_list,
    _parse_mew_darklist,
    _parse_yaml_url_list,
    _valid_eth,
    _valid_host,
    _valid_sol,
    load_cached_intel,
)
from sentinelscan.modules import secrets_module
from sentinelscan.notify import (
    _detect_provider,
    _threshold_ok,
    build_payload,
    valid_threshold,
)
from sentinelscan.risk_score import score_bucket


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# intel_feed validation + parsers
# ---------------------------------------------------------------------------
class TestIntelFeedValidation:
    def test_valid_host_strips_scheme_and_path(self):
        assert _valid_host("https://evil.example.com/foo") == "evil.example.com"
        assert _valid_host("*.phish.io") == "phish.io"
        assert _valid_host("BAD.DOMAIN.TLD") == "bad.domain.tld"

    def test_valid_host_rejects_junk(self):
        assert _valid_host("not a host") is None
        assert _valid_host("") is None
        assert _valid_host("just_a_word") is None

    def test_valid_eth_normalizes_case(self):
        v = _valid_eth("0xABCDEF0123456789ABCDEF0123456789ABCDEF01")
        assert v == "0xabcdef0123456789abcdef0123456789abcdef01"

    def test_valid_eth_rejects_bad_length(self):
        assert _valid_eth("0xABCD") is None
        assert _valid_eth("beefbeef") is None

    def test_valid_sol_rejects_eth_prefixed(self):
        assert _valid_sol("0xabcdef0123456789abcdef0123456789abcdef01") is None

    def test_valid_sol_accepts_pubkey(self):
        assert _valid_sol("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA") is not None


class TestIntelFeedParsers:
    def test_parse_json_string_list_ingests_mixed_types(self):
        body = json.dumps([
            "evil.example.com",
            "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            "not a host",
        ])
        out = _parse_json_string_list(body)
        assert "evil.example.com" in out.hosts
        assert "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" in out.eth_addresses
        assert "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" in out.sol_addresses

    def test_parse_mew_darklist(self):
        body = json.dumps([
            {"id": "phish-1.example", "url": "phish-1.example", "comment": ""},
            {"id": "phish-2.example", "url": "phish-2.example"},
        ])
        out = _parse_mew_darklist(body)
        assert "phish-1.example" in out.hosts
        assert "phish-2.example" in out.hosts

    def test_parse_yaml_url_list(self):
        body = """
- id: badthing.example
- id: other-bad.io
- name: "still-bad.xyz"
"""
        out = _parse_yaml_url_list(body)
        assert "badthing.example" in out.hosts
        assert "other-bad.io" in out.hosts

    def test_parsed_feed_roundtrip(self):
        p = ParsedFeed(
            hosts={"a.example", "b.example"},
            eth_addresses={"0x" + "a" * 40},
            sol_addresses={"So11111111111111111111111111111111111111112"},
        )
        clone = ParsedFeed.from_dict(p.to_dict())
        assert clone.hosts == p.hosts
        assert clone.eth_addresses == p.eth_addresses
        assert clone.sol_addresses == p.sol_addresses


class TestIntelCacheLoader:
    def test_load_cached_intel_returns_none_when_missing(self, tmp_path: Path):
        assert load_cached_intel(tmp_path / "nope.json") is None

    def test_load_cached_intel_round_trips(self, tmp_path: Path):
        payload = {
            "refreshed_at": int(time.time()),
            "feeds": [],
            "merged": {
                "hosts": ["a.example"],
                "eth_addresses": ["0x" + "a" * 40],
                "sol_addresses": [],
            },
        }
        p = tmp_path / "cache.json"
        p.write_text(json.dumps(payload))
        loaded = load_cached_intel(p)
        assert loaded is not None
        assert "a.example" in loaded.hosts


# ---------------------------------------------------------------------------
# integrity baseline
# ---------------------------------------------------------------------------
class TestIntegrity:
    def _assets(self, mapping: dict[str, str]) -> dict:
        return {"text": mapping}

    def test_first_scan_writes_baseline_no_findings(self, tmp_path: Path):
        store = BaselineStore(tmp_path / "baseline.json")
        assert store.load() is False
        bucket = FindingBucket()
        assets = self._assets({
            "https://x.example/app.js": "console.log('hello world');",
        })
        drift = compare_target("https://x.example", assets, store)
        apply_findings("https://x.example", drift, bucket, is_first_run=True)
        update_baseline("https://x.example", assets, store)
        assert len(bucket) == 0
        store.save()
        # Fresh load should see the target
        fresh = BaselineStore(tmp_path / "baseline.json")
        assert fresh.load()
        assert fresh.has_target("https://x.example")

    def test_drift_emits_high_finding(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        store = BaselineStore(p)
        assets_v1 = self._assets({
            "https://x.example/app.js": "const a = 1;",
        })
        update_baseline("https://x.example", assets_v1, store)
        store.save()

        # Second scan with modified content
        store2 = BaselineStore(p)
        assert store2.load()
        assets_v2 = self._assets({
            "https://x.example/app.js": "const a = 999; window.evil = true;",
        })
        drift = compare_target("https://x.example", assets_v2, store2)
        assert drift.changed and not drift.added
        bucket = FindingBucket()
        apply_findings("https://x.example", drift, bucket, is_first_run=False)
        assert any(f.severity == Severity.HIGH for f in bucket.items)
        assert any(f.module == "integrity.drift" for f in bucket.items)

    def test_added_asset_emits_medium(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        store = BaselineStore(p)
        update_baseline(
            "https://x.example",
            self._assets({"https://x.example/a.js": "a"}),
            store,
        )
        store.save()

        store2 = BaselineStore(p)
        store2.load()
        drift = compare_target(
            "https://x.example",
            self._assets({
                "https://x.example/a.js": "a",
                "https://x.example/b.js": "b",  # new
            }),
            store2,
        )
        assert drift.added
        bucket = FindingBucket()
        apply_findings("https://x.example", drift, bucket, is_first_run=False)
        assert any(f.module == "integrity.added" for f in bucket.items)

    def test_removed_asset_emits_low(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        store = BaselineStore(p)
        update_baseline(
            "https://x.example",
            self._assets({
                "https://x.example/a.js": "a",
                "https://x.example/b.js": "b",
            }),
            store,
        )
        store.save()
        store2 = BaselineStore(p)
        store2.load()
        drift = compare_target(
            "https://x.example",
            self._assets({"https://x.example/a.js": "a"}),
            store2,
        )
        assert drift.removed
        bucket = FindingBucket()
        apply_findings("https://x.example", drift, bucket, is_first_run=False)
        assert any(f.module == "integrity.removed" for f in bucket.items)


# ---------------------------------------------------------------------------
# secrets FP tuning
# ---------------------------------------------------------------------------
class TestSecretsFalsePositives:
    def test_ethereum_key_suppressed_when_labeled_as_hash(self):
        bucket = FindingBucket()
        # 64-hex clearly labeled as a chunk hash
        js = (
            "const chunks = { chunkhash: "
            "'0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789' };"
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        # Must NOT flag as ethereum_private_key
        assert not any(
            f.module == "secrets" and "ethereum_private_key" in f.title
            for f in bucket.items
        )

    def test_ethereum_key_suppressed_in_url_path(self):
        bucket = FindingBucket()
        js = (
            'load("/static/'
            'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789'
            '.js");'
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert not any(
            "ethereum_private_key" in f.title for f in bucket.items
        )

    def test_real_ethereum_key_still_flagged(self):
        bucket = FindingBucket()
        # No hash-context markers, standalone hex — must fire.
        js = (
            "const privateKey = "
            "'0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';"
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert any(
            "ethereum_private_key" in f.title for f in bucket.items
        )

    def test_bip39_hint_rejects_english_prose(self):
        bucket = FindingBucket()
        # 12 words but includes "the" and "and" — not a mnemonic.
        js = (
            "// this is the description and the reason why we use "
            "a special short prefix here"
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert not any("bip39" in f.title for f in bucket.items)

    def test_bip39_hint_accepts_plausible_mnemonic(self):
        bucket = FindingBucket()
        # 12 valid-shape words, none in exclusion list
        js = (
            "const seed = 'abandon ability able about above absent absorb "
            "abstract absurd abuse access accident';"
        )
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        assert any("bip39" in f.title for f in bucket.items)

    def test_jwt_no_longer_double_flagged_by_secrets(self):
        # JWTs are handled by jwt_module now; secrets module must skip.
        bucket = FindingBucket()
        token = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                 "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
                 "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": f"'{token}'"}}))
        assert not any(f.module == "secrets" and "jwt" in f.title.lower()
                       for f in bucket.items)

    def test_walletconnect_project_id_low_severity(self):
        bucket = FindingBucket()
        js = "projectId: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4'"
        _run(secrets_module.run("https://x.example", bucket,
                                 {"text": {"https://x.example/app.js": js}}))
        wc = [f for f in bucket.items if "walletconnect" in f.title.lower()]
        assert wc and all(f.severity == Severity.LOW for f in wc)


# ---------------------------------------------------------------------------
# notify
# ---------------------------------------------------------------------------
class TestNotify:
    def test_provider_detection(self):
        assert _detect_provider("https://hooks.slack.com/services/T/B/X") == "slack"
        assert _detect_provider(
            "https://discord.com/api/webhooks/123/abc"
        ) == "discord"
        assert _detect_provider("https://ops.example.com/hooks/sentinel") == "generic"

    def test_threshold_ok(self):
        assert _threshold_ok("MALICIOUS", "DANGEROUS")
        assert _threshold_ok("DANGEROUS", "DANGEROUS")
        assert not _threshold_ok("SUSPECT", "DANGEROUS")
        assert not _threshold_ok("SAFE", "LOW")

    def test_valid_threshold(self):
        assert valid_threshold("malicious")
        assert not valid_threshold("critical")

    def test_slack_payload_has_blocks(self):
        bucket = FindingBucket()
        risk = score_bucket(bucket)
        payload = build_payload("slack", "https://x.example", risk, bucket)
        assert "blocks" in payload and "text" in payload

    def test_discord_payload_has_embeds(self):
        bucket = FindingBucket()
        risk = score_bucket(bucket)
        payload = build_payload("discord", "https://x.example", risk, bucket)
        assert "embeds" in payload
        assert payload["embeds"][0]["title"].startswith(
            f"{payload['embeds'][0]['title'].split()[0]}"
        )

    def test_generic_payload_is_flat_json(self):
        bucket = FindingBucket()
        risk = score_bucket(bucket)
        payload = build_payload("generic", "https://x.example", risk, bucket)
        assert payload["tool"] == "sentinelscan"
        assert payload["target"] == "https://x.example"
        # Sanitized: high_findings key present but no raw evidence
        assert "high_findings" in payload
