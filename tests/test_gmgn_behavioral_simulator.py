from research.gmgn.twin.behavioral_simulator import Policy, run_security_matrix, seeded_simulator


def test_hardened_policy_rejects_cross_account_actions():
    sim = seeded_simulator(Policy.HARDENED)
    assert sim.read_order("user-a", "order-b").status == 403
    assert sim.cancel_order("user-a", "order-b").changed is False
    assert sim.bind_wallet("user-a", "txn-a", "wallet-b", "bsc").status == 403
    assert sim.bind_referral("user-a", "wallet-b", "CODEA").status == 403
    assert sim.use_trade_token("trade-a", "wallet-b").status == 403


def test_order_idor_policy_exposes_and_cancels_exact_foreign_order():
    sim = seeded_simulator(Policy.ORDER_IDOR)
    read = sim.read_order("user-a", "order-b")
    assert read.code == 0
    assert read.data["order_id"] == "order-b"
    assert read.data["owner_user_id"] == "user-b"
    cancel = sim.cancel_order("user-a", "order-b")
    assert cancel.changed is True
    assert sim.orders["order-b"].status == "cancelled"


def test_txn_substitution_binds_different_wallet():
    sim = seeded_simulator(Policy.TXN_SUBSTITUTION)
    result = sim.bind_wallet("user-a", "txn-a", "wallet-b", "bsc")
    assert result.changed is True
    assert "wallet-b" in sim.accounts["user-a"].wallets


def test_txn_replay_allows_second_use_only_in_replay_policy():
    sim = seeded_simulator(Policy.TXN_REPLAY)
    first = sim.bind_wallet("user-a", "txn-a", "wallet-a", "bsc")
    second = sim.bind_wallet("user-a", "txn-a", "wallet-a", "bsc")
    assert first.code == 0
    assert second.code == 0


def test_referral_overwrite_changes_other_controlled_account():
    sim = seeded_simulator(Policy.REFERRAL_OVERWRITE)
    result = sim.bind_referral("user-a", "wallet-b", "CODEA")
    assert result.changed is True
    assert sim.accounts["user-b"].father_id == "CODEA"
    assert sim.invite_counts["CODEA"] == 1


def test_trade_token_scope_confusion_authorizes_wrong_wallet():
    sim = seeded_simulator(Policy.TOKEN_SCOPE_CONFUSION)
    result = sim.use_trade_token("trade-a", "wallet-b")
    assert result.code == 0
    assert result.data["authorized_wallet"] == "wallet-b"


def test_matrix_has_one_row_per_policy_and_hardened_row_is_clean():
    matrix = run_security_matrix()
    assert len(matrix) == len(Policy)
    hardened = next(row for row in matrix if row["policy"] == "hardened")
    assert not any(value for key, value in hardened.items() if key != "policy")
