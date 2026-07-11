from research.gmgn.twin.lifecycle_simulator import (
    LifecyclePolicy,
    LifecycleSimulator,
    run_lifecycle_matrix,
)


def _ticket(sim: LifecycleSimulator) -> str:
    nonce = sim.issue_nonce("user-a", "wallet-a", "bsc", "bind_wallet").data["nonce_id"]
    result = sim.verify_signature("user-a", nonce, "wallet-a", "bsc", "bind_wallet", True)
    assert result.code == 0
    return result.data["txn_id"]


def test_hardened_ticket_binds_wallet_chain_purpose_and_is_single_use():
    sim = LifecycleSimulator()
    txn = _ticket(sim)
    assert sim.consume_ticket("user-a", txn, "wallet-b", "bsc", "bind_wallet").status == 403
    assert sim.consume_ticket("user-a", txn, "wallet-a", "sol", "bind_wallet").status == 403
    assert sim.consume_ticket("user-a", txn, "wallet-a", "bsc", "unbind_wallet").status == 403
    assert sim.consume_ticket("user-a", txn, "wallet-a", "bsc", "bind_wallet").code == 0
    assert sim.consume_ticket("user-a", txn, "wallet-a", "bsc", "bind_wallet").status == 409


def test_wallet_chain_and_purpose_confusion_policies_are_detectable():
    wallet_sim = LifecycleSimulator(LifecyclePolicy.TXN_WALLET_SUBSTITUTION)
    assert wallet_sim.consume_ticket("user-a", _ticket(wallet_sim), "wallet-b", "bsc", "bind_wallet").changed

    chain_sim = LifecycleSimulator(LifecyclePolicy.TXN_CHAIN_CONFUSION)
    assert chain_sim.consume_ticket("user-a", _ticket(chain_sim), "wallet-a", "sol", "bind_wallet").code == 0

    purpose_sim = LifecycleSimulator(LifecyclePolicy.TXN_PURPOSE_CONFUSION)
    assert purpose_sim.consume_ticket("user-a", _ticket(purpose_sim), "wallet-a", "bsc", "unbind_wallet").code == 0


def test_nonce_and_ticket_expiry_are_enforced():
    sim = LifecycleSimulator()
    nonce = sim.issue_nonce("user-a", "wallet-a", "bsc", "bind_wallet", ttl=1).data["nonce_id"]
    sim.advance(1)
    assert sim.verify_signature("user-a", nonce, "wallet-a", "bsc", "bind_wallet", True).status == 410

    sim2 = LifecycleSimulator()
    nonce2 = sim2.issue_nonce("user-a", "wallet-a", "bsc", "bind_wallet").data["nonce_id"]
    txn = sim2.verify_signature("user-a", nonce2, "wallet-a", "bsc", "bind_wallet", True, ttl=1).data["txn_id"]
    sim2.advance(1)
    assert sim2.consume_ticket("user-a", txn, "wallet-a", "bsc", "bind_wallet").status == 410


def test_signature_wallet_substitution_and_nonce_replay_are_detectable():
    sim = LifecycleSimulator(LifecyclePolicy.SIGNATURE_SUBSTITUTION)
    nonce = sim.issue_nonce("user-a", "wallet-a", "bsc", "bind_wallet").data["nonce_id"]
    result = sim.verify_signature("user-a", nonce, "wallet-b", "bsc", "bind_wallet", True)
    assert result.code == 0

    replay = LifecycleSimulator(LifecyclePolicy.NONCE_REPLAY)
    nonce2 = replay.issue_nonce("user-a", "wallet-a", "bsc", "bind_wallet").data["nonce_id"]
    assert replay.verify_signature("user-a", nonce2, "wallet-a", "bsc", "bind_wallet", True).code == 0
    assert replay.verify_signature("user-a", nonce2, "wallet-a", "bsc", "bind_wallet", True).code == 0


def test_refresh_rotation_rejects_reuse_and_revokes_old_access():
    sim = LifecycleSimulator()
    session = sim.create_session("user-a").data
    rotated = sim.rotate_refresh(session["refresh_id"])
    assert rotated.code == 0
    assert sim.validate_access(session["access_id"]).status == 401
    reused = sim.rotate_refresh(session["refresh_id"])
    assert reused.status == 401
    assert reused.data["family_revoked"] is True
    assert sim.validate_access(rotated.data["access_id"]).status == 401


def test_refresh_reuse_and_old_access_survival_policies_are_detectable():
    reuse = LifecycleSimulator(LifecyclePolicy.REFRESH_REUSE)
    session = reuse.create_session("user-a").data
    assert reuse.rotate_refresh(session["refresh_id"]).code == 0
    assert reuse.rotate_refresh(session["refresh_id"]).code == 0

    access = LifecycleSimulator(LifecyclePolicy.ACCESS_SURVIVES_ROTATION)
    session2 = access.create_session("user-a").data
    assert access.rotate_refresh(session2["refresh_id"]).code == 0
    assert access.validate_access(session2["access_id"]).code == 0


def test_logout_revokes_family_unless_policy_is_vulnerable():
    sim = LifecycleSimulator()
    session = sim.create_session("user-a").data
    assert sim.logout(refresh_id=session["refresh_id"]).changed
    assert sim.validate_access(session["access_id"]).status == 401
    assert sim.rotate_refresh(session["refresh_id"]).status == 401

    vulnerable = LifecycleSimulator(LifecyclePolicy.LOGOUT_NOT_REVOKING)
    session2 = vulnerable.create_session("user-a").data
    assert vulnerable.logout(refresh_id=session2["refresh_id"]).changed is False
    assert vulnerable.validate_access(session2["access_id"]).code == 0


def test_lifecycle_matrix_isolated_and_hardened_row_is_clean():
    matrix = run_lifecycle_matrix()
    assert len(matrix) == len(LifecyclePolicy)

    hardened = next(row for row in matrix if row["policy"] == LifecyclePolicy.HARDENED.value)
    assert not any(value for key, value in hardened.items() if key != "policy")

    for policy in LifecyclePolicy:
        if policy is LifecyclePolicy.HARDENED:
            continue
        row = next(item for item in matrix if item["policy"] == policy.value)
        true_columns = {
            key for key, value in row.items()
            if key != "policy" and value
        }
        assert true_columns == {policy.value}
