from research.gmgn.twin.token_exposure_auditor import (
    ControlledTokenExposureEvidence,
    assess_contract,
    confirm_controlled_exposure,
    rank_token_exposure,
)


def contract(path="/account/session/detail", request=None, response=None, auth=True):
    return {
        "method": "POST",
        "path": path,
        "observations": 1,
        "query_keys": [],
        "request_shape": request or {},
        "response_shapes": {"200": response or {}},
        "auth_observed": auth,
    }


def test_token_response_plus_cross_account_selector_is_critical_review():
    result = assess_contract(contract(
        request={"session_id": "string", "user_id": "string"},
        response={"code": "integer", "data": {"refresh_token": "string"}},
    ))
    assert result.tier == "critical-review"
    assert result.credential_fields == ("refresh_token",)
    assert set(result.selector_fields) == {"session_id", "user_id"}


def test_masked_or_generic_fields_are_not_automatically_secret_hits():
    result = assess_contract(contract(
        path="/account/profile",
        request={"user_id": "string"},
        response={"data": {"token_count": "integer", "session_status": "string"}},
    ))
    assert result.credential_fields == ()
    assert result.tier != "critical-review"


def test_public_token_metadata_route_stays_low_without_credential_output():
    result = assess_contract(contract(
        path="/defi/quotation/v1/token/rank",
        request={"chain": "string"},
        response={"data": {"symbol": "string", "price": "number"}},
        auth=False,
    ))
    assert result.tier == "low"


def test_ranker_places_real_credential_shape_first():
    registry = {"contracts": [
        contract(path="/public/status", response={"ok": "boolean"}, auth=False),
        contract(
            path="/account/device/session",
            request={"device_id": "string"},
            response={"data": {"access_token": "string"}},
        ),
    ]}
    assert rank_token_exposure(registry)[0].credential_fields == ("access_token",)


def test_confirmation_requires_exact_b_credential_and_harmless_usability():
    evidence = ControlledTokenExposureEvidence(
        accounts_distinct=True,
        sessions_isolated=True,
        owner_baseline_ok=True,
        exact_b_object_returned_to_a=True,
        credential_field_present=True,
        credential_belongs_to_b=True,
        credential_unmasked=True,
        harmless_b_endpoint_usable=True,
        revoked_after_test=True,
    )
    assert confirm_controlled_exposure(evidence) == "confirmed_controlled_account_takeover"


def test_field_name_without_usability_is_not_called_takeover():
    evidence = ControlledTokenExposureEvidence(
        accounts_distinct=True,
        sessions_isolated=True,
        owner_baseline_ok=True,
        exact_b_object_returned_to_a=True,
        credential_field_present=True,
        credential_belongs_to_b=True,
        credential_unmasked=True,
        harmless_b_endpoint_usable=False,
        revoked_after_test=False,
    )
    assert confirm_controlled_exposure(evidence) == "credential_disclosure_unconfirmed_usability"
