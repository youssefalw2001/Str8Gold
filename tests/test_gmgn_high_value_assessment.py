from research.gmgn.twin.confidence import Confidence
from research.gmgn.twin.high_value_assessment import assess_high_value, rank_high_value
from research.gmgn.twin.surface_diff import SurfaceRecord


def _record(method="POST", path="/", keys=(), observed=True, auth=True):
    return SurfaceRecord(
        method=method,
        path=path,
        confidence=(
            Confidence.OBSERVED_PRODUCTION if observed
            else Confidence.INFERRED_FRONTEND
        ),
        request_keys=frozenset(keys),
        auth_observed=auth,
    )


def test_refresh_route_prioritizes_session_persistence_without_calling_it_confirmed():
    result = assess_high_value(_record(
        path="/account/refresh_access_token",
        keys=("refresh_token",),
    ))
    assert "session_persistence_or_account_takeover" in result.hypotheses
    assert result.tier in {"high", "critical-review"}
    assert "revocation boundary" in " ".join(result.confirmation_requirements)


def test_withdraw_authority_route_is_critical_review():
    result = assess_high_value(_record(
        path="/tapi/v1/wallet/withdraw",
        keys=("wallet_address", "trade_token", "to_address"),
    ))
    assert result.tier == "critical-review"
    assert "fund_impact_path" in result.hypotheses
    assert "transaction_authority_confusion" in result.hypotheses


def test_cross_account_mutation_requires_persistent_exact_object_change():
    result = assess_high_value(_record(
        path="/tapi/v1/order/cancel",
        keys=("wallet_address", "order_id"),
    ))
    assert "cross_account_state_change" in result.hypotheses
    joined = " ".join(result.confirmation_requirements)
    assert "persistent change" in joined
    assert "fresh session" in joined


def test_read_only_public_route_remains_low_priority():
    result = assess_high_value(_record(
        method="GET",
        path="/defi/quotation/v1/public/token/rank",
        keys=("chain",),
        auth=False,
    ))
    assert result.tier == "low"
    assert result.hypotheses == ()


def test_frontend_inference_is_not_treated_as_production_confirmation():
    result = assess_high_value(_record(
        path="/account/logout",
        keys=("access_token",),
        observed=False,
    ))
    assert result.confidence == "inferred_frontend"
    assert any("production-confirmed" in reason for reason in result.reasons)


def test_safe_guidance_forbids_third_party_targets_and_unapproved_fund_movement():
    result = assess_high_value(_record(
        path="/tapi/v1/wallet/transfer",
        keys=("wallet_address", "trade_token", "to_address"),
    ))
    text = " ".join(result.stop_conditions).lower()
    assert "not exclusively controlled" in text
    assert "third-party" in text
    assert "moving real funds" in text


def test_rank_high_value_orders_stronger_candidates_first():
    records = [
        _record(method="GET", path="/public/status", keys=(), auth=False),
        _record(
            path="/tapi/v1/wallet/withdraw",
            keys=("wallet_address", "trade_token", "to_address"),
        ),
    ]
    ranked = rank_high_value(records)
    assert ranked[0].key == "POST /tapi/v1/wallet/withdraw"
