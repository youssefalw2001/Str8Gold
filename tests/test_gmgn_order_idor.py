from research.gmgn.twin.differential_runner import IdentityProof
from research.gmgn.twin.order_idor import (
    OrderIdorEvidence,
    OrderSnapshot,
    evaluate_order_idor,
)
from research.gmgn.twin.verdict_engine import Verdict


def identity(*, isolated=True):
    return IdentityProof(
        actor_user_id="user-a",
        owner_user_id="user-b",
        actor_wallets=frozenset({"wallet-a"}),
        owner_wallets=frozenset({"wallet-b"}),
        subject_wallet="wallet-b",
        isolated_sessions=isolated,
    )


def order(status="open", private_fields=frozenset({"strategy", "limits"})):
    return OrderSnapshot(
        order_id="order-b-1",
        owner_user_id="user-b",
        wallet_address="wallet-b",
        status=status,
        private_fields=private_fields,
    )


def base(**overrides):
    values = dict(
        endpoint="/orders/detail",
        method="POST",
        identity=identity(),
        owner_baseline_status=200,
        owner_baseline_order=order(),
        cross_status=200,
        cross_body={"code": 0},
        cross_order=None,
        owner_after=None,
        owner_fresh=None,
        action="read",
    )
    values.update(overrides)
    return OrderIdorEvidence(**values)


def test_confirms_exact_private_cross_account_read():
    result = evaluate_order_idor(base(cross_order=order()))
    assert result.verdict is Verdict.CONFIRMED_CROSS_ACCOUNT_READ


def test_public_fields_only_are_not_private_read():
    public = order(private_fields=frozenset({"status", "wallet_address"}))
    result = evaluate_order_idor(base(
        cross_order=public,
        publicly_derivable_fields=frozenset({"status", "wallet_address"}),
    ))
    assert result.verdict is Verdict.FALSE_POSITIVE


def test_different_order_id_does_not_confirm_idor():
    other = OrderSnapshot(
        order_id="order-a-9",
        owner_user_id="user-a",
        wallet_address="wallet-a",
        status="open",
        private_fields=frozenset({"strategy"}),
    )
    result = evaluate_order_idor(base(cross_order=other))
    assert result.verdict is Verdict.FALSE_POSITIVE


def test_rejection_is_high_confidence_secure_result():
    result = evaluate_order_idor(base(cross_status=403))
    assert result.verdict is Verdict.REJECTED


def test_cancel_requires_owner_state_change():
    result = evaluate_order_idor(base(
        action="cancel",
        owner_after=order(status="cancelled"),
        owner_fresh=order(status="cancelled"),
    ))
    assert result.verdict is Verdict.CONFIRMED_PERSISTENT_STATE_CHANGE


def test_success_response_without_state_change_is_false_positive():
    result = evaluate_order_idor(base(
        action="cancel",
        owner_after=order(status="open"),
        owner_fresh=order(status="open"),
    ))
    assert result.verdict is Verdict.FALSE_POSITIVE


def test_shared_session_makes_result_inconclusive():
    result = evaluate_order_idor(base(
        identity=identity(isolated=False),
        cross_order=order(),
    ))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_invalid_owner_baseline_is_inconclusive():
    wrong_owner = OrderSnapshot(
        order_id="order-b-1",
        owner_user_id="user-a",
        wallet_address="wallet-b",
        status="open",
        private_fields=frozenset({"strategy"}),
    )
    result = evaluate_order_idor(base(owner_baseline_order=wrong_owner))
    assert result.verdict is Verdict.INCONCLUSIVE
