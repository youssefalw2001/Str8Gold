from research.gmgn.twin.research_orchestrator import ResearchInputs, build_report


def _observed_order_contract():
    return {
        "id": "capture-order-cancel",
        "method": "POST",
        "url": "https://gmgn.ai/tapi/v1/trading_bot/dca_order/cancel",
        "request_headers": {
            "Authorization": "<redacted>",
            "Content-Type": "application/json",
        },
        "request_body": {"order_id": "<redacted>", "wallet_address": "<redacted>"},
        "response_status": 200,
        "response_body": {"code": 0, "data": {"success": True}},
    }


def test_empty_inputs_stay_model_only_and_never_claim_equivalence():
    report = build_report(ResearchInputs())
    assert report.readiness["stage"] == "model_only"
    assert report.readiness["production_equivalence_claimed"] is False
    assert report.readiness["critical_vulnerability_claimed"] is False
    assert report.observed_contracts == 0
    assert report.frontend_candidates == 0
    assert len(report.digest_sha256) == 64


def test_observed_high_risk_contract_becomes_controlled_test_ready():
    report = build_report(ResearchInputs(observed_records=(_observed_order_contract(),)))
    assert report.observed_contracts == 1
    assert report.readiness["stage"] == "controlled_live_confirmation_ready"
    assert report.ranked_candidates[0]["confidence"] == "observed_production"
    assert "object_scoped" in report.ranked_candidates[0]["categories"]
    assert "state_changing" in report.ranked_candidates[0]["categories"]


def test_report_includes_separate_high_value_authorization_queue():
    report = build_report(ResearchInputs(observed_records=(_observed_order_contract(),)))
    assert report.high_value_candidates
    candidate = report.high_value_candidates[0]
    assert candidate["confidence"] == "observed_production"
    assert "cross_account_state_change" in candidate["hypotheses"]
    assert candidate["confirmation_requirements"]
    assert candidate["stop_conditions"]
    assert report.readiness["critical_vulnerability_claimed"] is False


def test_frontend_only_candidate_is_not_upgraded_to_production():
    report = build_report(ResearchInputs(frontend_endpoints=({
        "method": "POST",
        "path": "/account/bind_wallet",
        "parameter_names": ["wallet_address", "txn_id", "signature"],
        "source_id": "bundle-a.js",
    },)))
    assert report.readiness["stage"] == "offline_prioritization_ready"
    assert report.observed_contracts == 0
    assert report.ranked_candidates[0]["confidence"] == "inferred_frontend"
    assert report.high_value_candidates[0]["confidence"] == "inferred_frontend"
    assert report.readiness["production_equivalence_claimed"] is False


def test_report_includes_calibration_and_all_simulator_matrices():
    report = build_report(ResearchInputs(observed_records=(_observed_order_contract(),)))
    profile = report.production_profile
    assert profile["access_ttl_seconds"]["value"] == 1800
    assert profile["access_ttl_seconds"]["confidence"] == "observed_production"
    assert profile["refresh_ttl_seconds"]["confidence"] == "hypothetical"
    assert len(report.behavioral_matrix) > 1
    assert len(report.lifecycle_matrix) > 1


def test_report_is_deterministic_for_identical_inputs():
    inputs = ResearchInputs(
        observed_records=(_observed_order_contract(),),
        frontend_endpoints=("/xapi/v1/account/order/detail",),
    )
    assert build_report(inputs).digest_sha256 == build_report(inputs).digest_sha256
