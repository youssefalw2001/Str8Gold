from research.gmgn.twin.confidence import Confidence
from research.gmgn.twin.production_calibration import (
    BindingPolicy,
    IdentityContext,
    binding_differences,
    context_matches,
    observed_2026_07_profile,
)


def _ctx(**overrides):
    data = {
        "user_id": "user-a",
        "client_id": "client-a",
        "device_id": "device-a",
        "fingerprint": "fp-a",
        "jti": "jti-a",
        "app": "gmgn",
        "platform": "web",
    }
    data.update(overrides)
    return IdentityContext(**data)


def test_observed_profile_uses_30_minute_access_ttl():
    profile = observed_2026_07_profile()
    assert profile.access_ttl_seconds.value == 1800
    assert profile.access_ttl_seconds.confidence is Confidence.OBSERVED_PRODUCTION


def test_unobserved_lifecycle_rules_remain_hypothetical():
    profile = observed_2026_07_profile()
    assert profile.refresh_ttl_seconds.confidence is Confidence.HYPOTHETICAL
    assert profile.nonce_ttl_seconds.confidence is Confidence.HYPOTHETICAL
    assert profile.ticket_ttl_seconds.confidence is Confidence.HYPOTHETICAL
    assert profile.rules["refresh_rotates"].confidence is Confidence.OBSERVED_PRODUCTION
    assert profile.rules["refresh_rotates"].value is False  # non-rotation confirmed
    assert profile.rules["logout_revokes_family"].confidence is Confidence.HYPOTHETICAL


def test_claim_presence_is_observed_but_server_binding_is_not_assumed():
    profile = observed_2026_07_profile()
    assert profile.rules["claim_client_id_present"].value is True
    assert profile.rules["claim_client_id_present"].confidence is Confidence.OBSERVED_PRODUCTION
    assert profile.rules["server_binds_client_id"].confidence is Confidence.HYPOTHETICAL
    assert profile.binding_policy.bind_client is False


def test_user_only_binding_accepts_device_change():
    expected = _ctx()
    presented = _ctx(device_id="device-b", fingerprint="fp-b", jti="jti-b")
    assert context_matches(expected, presented, BindingPolicy(bind_user=True))


def test_strict_binding_rejects_client_device_fingerprint_and_jti_changes():
    strict = BindingPolicy(
        bind_user=True,
        bind_client=True,
        bind_device=True,
        bind_fingerprint=True,
        bind_jti=True,
        bind_app=True,
        bind_platform=True,
    )
    expected = _ctx()
    assert context_matches(expected, _ctx(), strict)
    assert not context_matches(expected, _ctx(client_id="client-b"), strict)
    assert not context_matches(expected, _ctx(device_id="device-b"), strict)
    assert not context_matches(expected, _ctx(fingerprint="fp-b"), strict)
    assert not context_matches(expected, _ctx(jti="jti-b"), strict)


def test_missing_required_binding_value_fails_closed():
    strict_device = BindingPolicy(bind_user=True, bind_device=True)
    expected = _ctx(device_id="")
    presented = _ctx(device_id="")
    assert not context_matches(expected, presented, strict_device)


def test_binding_differences_reports_every_changed_dimension():
    expected = _ctx()
    presented = _ctx(client_id="client-b", device_id="device-b", platform="ios")
    assert binding_differences(expected, presented) == ["client_id", "device_id", "platform"]


def test_profile_serialization_preserves_confidence_provenance():
    data = observed_2026_07_profile().to_dict()
    assert data["access_ttl_seconds"]["confidence"] == "observed_production"
    assert data["refresh_ttl_seconds"]["confidence"] == "hypothetical"
    assert data["rules"]["claim_jti_present"]["source"] == "redacted-jwt"
