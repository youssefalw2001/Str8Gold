import json
from pathlib import Path

from research.gmgn.twin.har_importer import (
    import_har,
    records_from_har,
    sanitize_har_to_file,
)


def _har_fixture(tmp_path: Path) -> Path:
    payload = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://gmgn.ai/tapi/v1/fourmeme/bind_invite?ref=CODEXYZ",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer eyJfake.header.value"},
                            {"name": "Content-Type", "value": "application/json"},
                        ],
                        "postData": {"text": json.dumps({
                            "wallet_address": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                            "referral_code": "CODEXYZ",
                        })},
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"},
                            {"name": "Set-Cookie", "value": "sid=abcdef"},
                        ],
                        "content": {"text": json.dumps({"code": 0})},
                    },
                    "time": 42,
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://gmgn.ai/defi/quotation/v1/pairs/sol/new_pairs/1h",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"},
                        ],
                        "content": {"text": "{\"data\": []}"},
                    },
                    "time": 12,
                },
            ]
        }
    }
    path = tmp_path / "sample.har.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_import_har_redacts_authorization_and_wallet_addresses(tmp_path):
    result = import_har(_har_fixture(tmp_path))
    assert result["record_count"] == 2
    first = result["records"][0]
    assert first["request_headers"]["authorization"] == "<REDACTED>"
    body = first["request_body"]
    # The redactor prefers the key-based label (wallet_address is in
    # IDENTITY_KEYS) over the shape-based EVM_WALLET label.
    assert body["wallet_address"].startswith("<WALLET_ADDRESS")
    # Response cookie header must be redacted.
    assert first["response_headers"]["set-cookie"] == "<REDACTED>"


def test_records_from_har_produces_registry_ready_records(tmp_path):
    payload = import_har(_har_fixture(tmp_path))
    adapted = records_from_har(payload)
    assert len(adapted) == 2
    first = adapted[0]
    assert first["method"] == "POST"
    assert first["response_status"] == 200
    assert first["url"].endswith("/tapi/v1/fourmeme/bind_invite")
    assert first["path"] == "/tapi/v1/fourmeme/bind_invite"
    assert first["source_id"] == "har#0"


def test_records_from_har_accepts_a_bare_list(tmp_path):
    payload = import_har(_har_fixture(tmp_path))
    adapted_via_dict = records_from_har(payload)
    adapted_via_list = records_from_har(payload["records"])
    assert adapted_via_dict == adapted_via_list


def test_records_from_har_accepts_a_path(tmp_path):
    path = _har_fixture(tmp_path)
    adapted = records_from_har(path)
    assert len(adapted) == 2
    assert adapted[0]["method"] == "POST"


def test_sanitize_har_to_file_writes_deterministic_sanitized_json(tmp_path):
    source = _har_fixture(tmp_path)
    destination = tmp_path / "out" / "sanitized.json"
    result = sanitize_har_to_file(source, destination)
    assert destination.exists()
    on_disk = json.loads(destination.read_text(encoding="utf-8"))
    assert on_disk["record_count"] == 2
    # No raw JWT-shape or wallet-shape values should survive to disk.
    dumped = destination.read_text(encoding="utf-8")
    assert "eyJfake.header.value" not in dumped
    assert "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" not in dumped
    # source_sha256 comes back from the helper.
    assert len(result["source_sha256"]) == 64
