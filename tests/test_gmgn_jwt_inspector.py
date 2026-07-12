import base64
import json

import pytest

from research.gmgn.twin.jwt_inspector import (
    MalformedJWT,
    analyze,
    split,
    summarize,
)
from research.gmgn.twin.production_calibration import observed_2026_07_profile


def _b64url(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _jwt(header: dict, payload: dict, signature: str = "sig-placeholder") -> str:
    return f"{_b64url(header)}.{_b64url(payload)}.{signature}"


def test_split_returns_header_payload_and_signature_flag():
    token = _jwt({"alg": "ES256", "typ": "JWT"}, {"user_id": "u", "iat": 1000, "exp": 2800})
    header, payload, signature_present = split(token)
    assert header["alg"] == "ES256"
    assert payload["iat"] == 1000
    assert signature_present is True


def test_split_rejects_missing_segments():
    with pytest.raises(MalformedJWT):
        split("not.a-token")
    with pytest.raises(MalformedJWT):
        split("")
    with pytest.raises(MalformedJWT):
        split(12345)  # type: ignore[arg-type]


def test_analyze_computes_ttl_and_binding_gaps():
    token = _jwt(
        {"alg": "ES256", "typ": "JWT"},
        {
            "user_id": "u",
            "client_id": "c",
            "device_id": "d",
            "fingerprint": "fp",
            "jti": "j",
            "iat": 1000,
            "exp": 2800,
        },
    )
    analysis = analyze(token)
    assert analysis.algorithm == "ES256"
    assert analysis.ttl_seconds == 1800
    assert set(analysis.observed_binding_claims) >= {"client_id", "device_id", "fingerprint", "jti"}
    assert set(analysis.missing_binding_claims) <= {"app", "platform"}
    assert analysis.signature_present is True
    assert analysis.algorithm_is_none is False


def test_analyze_flags_alg_none_and_empty_signature():
    token = _jwt({"alg": "none", "typ": "JWT"}, {"user_id": "u"}, signature="")
    analysis = analyze(token)
    assert analysis.algorithm_is_none is True
    assert analysis.signature_present is False


def test_analyze_records_profile_name_when_supplied():
    profile = observed_2026_07_profile()
    token = _jwt({"alg": "ES256", "typ": "JWT"}, {"user_id": "u", "iat": 1000, "exp": 2800})
    analysis = analyze(token, profile=profile)
    assert analysis.profile_compared == profile.name


def test_analyze_never_emits_raw_claim_values():
    token = _jwt(
        {"alg": "ES256", "typ": "JWT"},
        {
            "user_id": "sensitive-user-id-abc123",
            "wallet": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "iat": 1000,
            "exp": 2800,
        },
    )
    analysis = analyze(token)
    dumped = json.dumps(analysis.to_dict())
    assert "sensitive-user-id-abc123" not in dumped
    assert "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" not in dumped


def test_summarize_surfaces_missing_binding_observation():
    token = _jwt({"alg": "ES256", "typ": "JWT"}, {"user_id": "u", "iat": 1000, "exp": 2800})
    result = summarize(analyze(token))
    joined = " ".join(result["observations"])
    assert "Binding claims not present" in joined
    assert "attestation-gated harness" in result["note"]


def test_summarize_flags_long_ttl_and_alg_none():
    token = _jwt(
        {"alg": "none", "typ": "JWT"},
        {"user_id": "u", "iat": 1000, "exp": 1000 + 7200},
        signature="",
    )
    result = summarize(analyze(token))
    joined = " ".join(result["observations"])
    assert "alg=none" in joined
    assert "> 1 hour" in joined or "> 1 hour" in joined.replace("(>1 hour)", "> 1 hour")


def test_summarize_compares_against_observed_profile_when_provided():
    profile = observed_2026_07_profile()
    # Token missing every profile-observed claim key.
    token = _jwt({"alg": "ES256", "typ": "JWT"}, {"user_id": "u", "iat": 1000, "exp": 2800})
    result = summarize(analyze(token, profile=profile), profile=profile)
    joined = " ".join(result["observations"])
    assert "production-observed" in joined
    assert "absent from this token" in joined
