from research.gmgn.twin.confidence import Confidence
from research.gmgn.twin.surface_diff import (
    SurfaceRecord,
    assess_risk,
    diff_surfaces,
    merge_records,
    rank_surface,
    records_from_frontend,
    records_from_registry,
)


def test_registry_records_preserve_observed_production_confidence():
    registry = {
        "contracts": [
            {
                "method": "POST",
                "path": "/account/bind_wallet",
                "confidence": "observed_production",
                "auth_observed": True,
                "request_shape": {
                    "wallet_address": "string",
                    "txn_id": "string",
                    "chain": "string",
                },
                "status_codes": [200, 403],
                "source_ids": ["har-1"],
            }
        ]
    }
    record = records_from_registry(registry)[0]
    assert record.confidence is Confidence.OBSERVED_PRODUCTION
    assert record.request_keys >= {"wallet_address", "txn_id", "chain"}
    assert record.auth_observed is True


def test_frontend_paths_are_never_upgraded_to_observed_production():
    record = records_from_frontend(
        [{"method": "POST", "path": "/account/new_route", "parameter_names": ["wallet_address"]}]
    )[0]
    assert record.confidence is Confidence.INFERRED_FRONTEND
    assert record.auth_observed is False


def test_merge_keeps_strongest_provenance_and_combines_fields():
    frontend = SurfaceRecord(
        method="POST",
        path="/account/bind_wallet",
        confidence=Confidence.INFERRED_FRONTEND,
        request_keys=frozenset({"wallet_address", "txn_id"}),
    )
    observed = SurfaceRecord(
        method="POST",
        path="/account/bind_wallet",
        confidence=Confidence.OBSERVED_PRODUCTION,
        request_keys=frozenset({"chain"}),
        auth_observed=True,
        status_codes=frozenset({200}),
    )
    merged = merge_records([frontend, observed])[0]
    assert merged.confidence is Confidence.OBSERVED_PRODUCTION
    assert merged.request_keys == frozenset({"wallet_address", "txn_id", "chain"})
    assert merged.auth_observed is True


def test_surface_diff_detects_new_endpoint_and_contract_drift():
    old = [
        SurfaceRecord(
            method="POST",
            path="/account/trade_token",
            confidence=Confidence.OBSERVED_PRODUCTION,
            request_keys=frozenset({"wallet_address"}),
        )
    ]
    new = [
        SurfaceRecord(
            method="POST",
            path="/account/trade_token",
            confidence=Confidence.OBSERVED_PRODUCTION,
            request_keys=frozenset({"wallet_address", "chain"}),
            auth_observed=True,
            status_codes=frozenset({200, 403}),
        ),
        SurfaceRecord(
            method="POST",
            path="/account/unbind_wallet",
            confidence=Confidence.INFERRED_FRONTEND,
            request_keys=frozenset({"wallet_address", "txn_id"}),
        ),
    ]
    diff = diff_surfaces(old, new)
    assert [r.key for r in diff.added] == ["POST /account/unbind_wallet"]
    assert diff.changed[0]["request_keys_added"] == ["chain"]
    assert diff.changed[0]["auth_observed"] == {"before": False, "after": True}
    assert diff.changed[0]["status_codes_added"] == [200, 403]


def test_wallet_signature_binding_route_scores_as_high_priority():
    record = SurfaceRecord(
        method="POST",
        path="/account/bind_wallet",
        confidence=Confidence.OBSERVED_PRODUCTION,
        request_keys=frozenset({"wallet_address", "txn_id", "signature", "chain"}),
        auth_observed=True,
    )
    risk = assess_risk(record)
    assert risk.score >= 80
    assert risk.tier == "critical-review"
    assert "wallet_scoped" in risk.categories
    assert "token_or_signature" in risk.categories
    assert "state_changing" in risk.categories
    assert "single-use" in risk.recommended_test


def test_exact_order_cancel_is_ranked_above_public_quote():
    cancel = SurfaceRecord(
        method="POST",
        path="/tapi/v1/trading_bot/dca_order/cancel",
        confidence=Confidence.OBSERVED_PRODUCTION,
        request_keys=frozenset({"order_id", "chain"}),
        auth_observed=True,
    )
    quote = SurfaceRecord(
        method="GET",
        path="/defi/quotation/v1/pairs/sol/new_pairs",
        confidence=Confidence.OBSERVED_PRODUCTION,
        request_keys=frozenset(),
        auth_observed=False,
    )
    ranked = rank_surface([quote, cancel])
    assert ranked[0].key == cancel.key
    assert ranked[0].score > ranked[1].score


def test_synthetic_endpoint_cannot_look_production_confirmed():
    synthetic = SurfaceRecord(
        method="POST",
        path="/account/hypothetical_wallet_takeover",
        confidence=Confidence.SYNTHETIC_ONLY,
        request_keys=frozenset({"wallet_address", "txn_id"}),
        auth_observed=False,
    )
    risk = assess_risk(synthetic)
    assert risk.confidence == "synthetic_test_only"
    assert any("hypothetical or synthetic" in reason for reason in risk.reasons)
