from __future__ import annotations

import json
from pathlib import Path

from research.gmgn.twin.har_importer import import_har
from research.gmgn.twin.verdict_engine import Observation, Verdict, classify


def test_unproven_identity_is_inconclusive() -> None:
    decision = classify(Observation(owner_baseline_ok=True, downstream_error_only=True))
    assert decision.verdict is Verdict.INCONCLUSIVE


def test_downstream_error_is_not_auth_bypass() -> None:
    decision = classify(Observation(
        owner_baseline_ok=True,
        identity_isolation_proven=True,
        ownership_proven=True,
        downstream_error_only=True,
    ))
    assert decision.verdict is Verdict.DOWNSTREAM_PROCESSING_ONLY


def test_unsigned_transaction_is_not_cross_account_write() -> None:
    decision = classify(Observation(
        owner_baseline_ok=True,
        identity_isolation_proven=True,
        ownership_proven=True,
        unsigned_transaction_only=True,
    ))
    assert decision.verdict is Verdict.EXPECTED_TRANSACTION_BUILDER


def test_persistent_cross_account_change_is_confirmed() -> None:
    decision = classify(Observation(
        owner_baseline_ok=True,
        identity_isolation_proven=True,
        ownership_proven=True,
        unauthorized_state_changed=True,
        persisted_after_fresh_session=True,
    ))
    assert decision.verdict is Verdict.CONFIRMED_PERSISTENT_STATE_CHANGE


def test_har_importer_redacts_auth_and_wallets(tmp_path: Path) -> None:
    wallet = "0x1111111111111111111111111111111111111111"
    jwt = "eyJaaaaaaaaaaaaaaaaaaaaaaaa.eyJbbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc"
    har = {
        "log": {
            "entries": [{
                "request": {
                    "method": "POST",
                    "url": "https://gmgn.ai/test",
                    "headers": [{"name": "Authorization", "value": f"Bearer {jwt}"}],
                    "postData": {"text": json.dumps({"from_address": wallet})},
                },
                "response": {
                    "status": 200,
                    "headers": [],
                    "content": {"text": json.dumps({"wallet_address": wallet})},
                },
                "time": 12,
            }]
        }
    }
    source = tmp_path / "capture.har"
    source.write_text(json.dumps(har))
    result = import_har(source)
    record = result["records"][0]
    assert record["request_headers"]["authorization"] == "<REDACTED>"
    assert record["request_body"]["from_address"].startswith("<FROM_ADDRESS_")
    assert record["response_body"]["wallet_address"].startswith("<WALLET_ADDRESS_")
    assert wallet not in json.dumps(result)
    assert jwt not in json.dumps(result)
