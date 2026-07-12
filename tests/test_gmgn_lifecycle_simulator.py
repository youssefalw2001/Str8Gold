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


# --- profile-calibrated behavior ---------------------------------------------


def test_observed_profile_supplies_ttl_defaults():
    from research.gmgn.twin.production_calibration import observed_2026_07_profile

    profile = observed_2026_07_profile()
    sim = LifecycleSimulator(profile=profile)

    session = sim.create_session("user-a").data
    access = sim.access_sessions[session["access_id"]]
    # observed_2026_07_profile records 1800s access TTL.
    assert access.expires_at - access.issued_at == 1800


def test_observed_profile_models_refresh_non_rotation_on_hardened_policy():
    from research.gmgn.twin.production_calibration import observed_2026_07_profile

    profile = observed_2026_07_profile()
    sim = LifecycleSimulator(profile=profile)
    session = sim.create_session("user-a").data

    # Under the observed profile refresh_rotates=False, so the same
    # refresh token remains reusable and no family revocation fires.
    first = sim.rotate_refresh(session["refresh_id"])
    second = sim.rotate_refresh(session["refresh_id"])
    assert first.code == 0
    assert second.code == 0
    # Original access is still valid under observed non-rotation.
    assert sim.validate_access(session["access_id"]).code == 0


def test_observed_profile_matrix_reflects_observed_behavior_on_hardened_row():
    from research.gmgn.twin.production_calibration import observed_2026_07_profile

    matrix = run_lifecycle_matrix(profile=observed_2026_07_profile())
    hardened = next(row for row in matrix if row["policy"] == "hardened")

    # Observed rules (refresh_rotates=False + logout_revokes_family=False)
    # imply a coupled trio: refresh reuse is directly observed, logout
    # non-revocation is directly observed, and access-survives-rotation
    # follows structurally because when the profile says nothing rotates,
    # nothing gets invalidated on rotation either.
    assert hardened["refresh_reuse"] is True
    assert hardened["logout_not_revoking"] is True
    assert hardened["access_survives_rotation"] is True

    # Non-lifecycle authorization classes remain False because the profile
    # does not (yet) claim production exhibits nonce/signature/ticket
    # weaknesses. Those live under vulnerable policy rows, not hardened.
    for column in (
        "nonce_replay",
        "signature_substitution",
        "txn_wallet_substitution",
        "txn_chain_confusion",
        "txn_purpose_confusion",
        "txn_replay",
    ):
        assert hardened[column] is False, f"observed profile leaked into {column}"


def test_identity_binding_rejects_context_mismatch():
    from research.gmgn.twin.production_calibration import (
        BindingPolicy,
        IdentityContext,
        LifecycleProfile,
        observed_2026_07_profile,
    )

    base = observed_2026_07_profile()
    strict = LifecycleProfile(
        name="hypothetical-strict",
        access_ttl_seconds=base.access_ttl_seconds,
        refresh_ttl_seconds=base.refresh_ttl_seconds,
        nonce_ttl_seconds=base.nonce_ttl_seconds,
        ticket_ttl_seconds=base.ticket_ttl_seconds,
        binding_policy=BindingPolicy(
            bind_user=True,
            bind_client=True,
            bind_device=True,
            bind_fingerprint=True,
        ),
        rules=base.rules,
    )
    sim = LifecycleSimulator(profile=strict)
    established = IdentityContext(
        user_id="user-a",
        client_id="client-1",
        device_id="device-1",
        fingerprint="fp-1",
    )
    session = sim.create_session("user-a", identity_context=established).data

    # Correct context passes.
    ok = sim.validate_access(session["access_id"], presented_context=established)
    assert ok.code == 0

    # Different device fails closed.
    swapped = IdentityContext(
        user_id="user-a",
        client_id="client-1",
        device_id="device-2",
        fingerprint="fp-1",
    )
    denied = sim.validate_access(session["access_id"], presented_context=swapped)
    assert denied.status == 401
    assert denied.data["reason"] == "identity_binding_mismatch"

    # No presented context also fails closed.
    missing = sim.validate_access(session["access_id"], presented_context=None)
    assert missing.status == 401
    assert missing.data["reason"] == "identity_binding_required"


def test_no_profile_preserves_abstract_defaults_and_matrix():
    # Backward compatibility guard: constructor with no profile behaves
    # identically to the pre-calibration release.
    sim = LifecycleSimulator()
    session = sim.create_session("user-a").data
    access = sim.access_sessions[session["access_id"]]
    assert access.expires_at - access.issued_at == 900

    # Hardened matrix without profile stays clean.
    matrix = run_lifecycle_matrix()
    hardened = next(row for row in matrix if row["policy"] == "hardened")
    assert not any(value for key, value in hardened.items() if key != "policy")
