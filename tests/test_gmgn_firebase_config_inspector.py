import json

import pytest

from research.gmgn.twin.firebase_config_inspector import (
    FirebaseConfig,
    analyze,
    read_config,
)


def _config(overrides: dict | None = None) -> dict:
    base = {
        "apiKey": "AIzaSy-fake-key-value-only-for-tests-123456",
        "authDomain": "example-project.firebaseapp.com",
        "databaseURL": "https://example-project-default-rtdb.firebaseio.com",
        "projectId": "example-project",
        "storageBucket": "example-project.appspot.com",
        "messagingSenderId": "1234567890",
        "appId": "1:1234567890:web:abcdef",
        "measurementId": "G-XXXXXX",
    }
    base.update(overrides or {})
    return base


def test_read_config_extracts_known_and_extra_keys():
    payload = _config({"customField": "extra"})
    config = read_config(payload)
    assert config.project_id == "example-project"
    assert config.auth_domain == "example-project.firebaseapp.com"
    assert config.database_url == "https://example-project-default-rtdb.firebaseio.com"
    assert config.storage_bucket == "example-project.appspot.com"
    assert config.api_key_present is True
    assert config.api_key_prefix == "AIzaSy-f"
    assert config.extra_keys == ("customField",)


def test_read_config_handles_missing_keys_as_empty_strings():
    config = read_config({"projectId": "x"})
    assert isinstance(config, FirebaseConfig)
    assert config.project_id == "x"
    assert config.auth_domain == ""
    assert config.api_key_present is False
    assert config.api_key_prefix == ""


def test_read_config_reads_from_path(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(_config()), encoding="utf-8")
    from_dict = read_config(_config())
    from_path = read_config(path)
    from_str = read_config(str(path))
    assert from_dict == from_path == from_str


def test_read_config_rejects_malformed_input():
    with pytest.raises(TypeError):
        read_config(42)  # type: ignore[arg-type]


def test_analyze_produces_surface_hints_for_default_domains():
    result = analyze(_config()).to_dict()
    hints = " ".join(result["surface_hints"])
    assert "example-project" in hints
    assert "Realtime Database URL" in hints
    assert "Storage bucket" in hints


def test_analyze_flags_default_domain_indicators_as_hypotheses_only():
    result = analyze(_config()).to_dict()
    joined = " ".join(result["indicators"])
    assert "default *.firebaseapp.com" in joined
    assert "overly permissive Security Rules" in joined
    assert "*.appspot.com" in joined


def test_analyze_records_controlled_test_requirement_for_reachable_surfaces():
    result = analyze(_config()).to_dict()
    joined = " ".join(result["controlled_tests"])
    assert "controlled Firebase auth account" in joined
    assert "attestation-gated" in joined
    assert "verdict_engine" in joined


def test_analyze_notes_public_api_key_as_non_finding():
    result = analyze(_config()).to_dict()
    joined = " ".join(result["indicators"])
    assert "public identifier by design" in joined
    assert "Presence is not a finding" in joined


def test_analyze_flags_unrecognizable_payload():
    result = analyze({"foo": "bar"}).to_dict()
    joined = " ".join(result["indicators"])
    assert "no recognizable Firebase Web SDK keys" in joined
    assert "service-account material" in joined


def test_analyze_recognizes_regional_realtime_database_url():
    payload = _config({"databaseURL": "https://x-default-rtdb.europe-west1.firebasedatabase.app"})
    result = analyze(payload).to_dict()
    joined = " ".join(result["indicators"])
    assert "overly permissive Security Rules" in joined


def test_note_disclaims_probing_and_requires_attestation():
    result = analyze(_config()).to_dict()
    assert "never issues Firebase API calls" in result["note"]
    assert "typed attestation" in result["note"]


def test_analyze_does_not_emit_full_api_key_value():
    payload = _config()
    result = analyze(payload).to_dict()
    dumped = json.dumps(result)
    assert payload["apiKey"] not in dumped
