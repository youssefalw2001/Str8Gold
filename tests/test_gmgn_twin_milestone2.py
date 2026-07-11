from research.gmgn.twin.contract_registry import ContractRegistry
from research.gmgn.twin.differential_runner import (
    DifferentialEvidence,
    IdentityProof,
    evaluate,
)
from research.gmgn.twin.state_snapshot import StateSnapshot, diff_snapshots, persisted_changes
from research.gmgn.twin.verdict_engine import Verdict


WALLET_A = "WALLET_A"
WALLET_B = "WALLET_B"


def proof(*, isolated=True):
    return IdentityProof(
        actor_user_id="USER_A",
        owner_user_id="USER_B",
        actor_wallets=frozenset({WALLET_A}),
        owner_wallets=frozenset({WALLET_B}),
        subject_wallet=WALLET_B,
        isolated_sessions=isolated,
    )


def snap(label, session, invited_code="", linked=None):
    return StateSnapshot(
        account_label=label,
        user_id_token=f"{label}_ID",
        session_label=session,
        sections={
            "referral": {"invited_code": invited_code},
            "wallets": {"linked": linked or []},
            "server_time": 123456,
        },
    )


def test_contract_registry_merges_observed_shapes_without_claiming_required_fields():
    registry = ContractRegistry()
    registry.ingest([
        {
            "method": "POST",
            "url": "https://gmgn.ai/example?chain=bsc",
            "request_headers": {"authorization": "<TOKEN>", "content-type": "application/json"},
            "request_body": {"from_address": "<WALLET>", "amount": 1},
            "response_status": 200,
            "response_body": {"code": 0, "data": {"ok": True}},
            "source_id": "har:1",
        },
        {
            "method": "POST",
            "url": "https://gmgn.ai/example?chain=sol&page=1",
            "request_headers": {"authorization": "<TOKEN>", "content-type": "application/json"},
            "request_body": {"from_address": "<WALLET>", "memo": "test"},
            "response_status": 400,
            "response_body": {"code": 400, "message": "invalid"},
            "source_id": "har:2",
        },
    ])

    contract = registry.get("POST", "/example")
    assert contract is not None
    assert contract.observations == 2
    assert contract.status_codes == {200, 400}
    assert contract.query_keys == {"chain", "page"}
    assert contract.auth_observed is True
    assert contract.request_shape["amount"]["optional"] is True
    assert contract.request_shape["memo"]["optional"] is True


def test_snapshot_diff_ignores_volatile_fields():
    before = snap("account_b", "old", invited_code="")
    after = StateSnapshot(
        account_label="account_b",
        user_id_token="account_b_ID",
        session_label="old",
        sections={
            "referral": {"invited_code": "CODE_A"},
            "wallets": {"linked": []},
            "server_time": 999999,
        },
    )
    changes = diff_snapshots(before, after)
    assert [change.path for change in changes] == ["referral.invited_code"]


def test_persisted_cross_account_state_change_is_confirmed():
    before_b = snap("account_b", "session-1", invited_code="")
    after_b = snap("account_b", "session-1", invited_code="CODE_A")
    fresh_b = snap("account_b", "session-2", invited_code="CODE_A")

    evidence = DifferentialEvidence(
        endpoint="/tapi/v1/fourmeme/bind_invite",
        method="POST",
        identity=proof(),
        owner_baseline_status=200,
        owner_baseline_body={"code": 0},
        cross_status=200,
        cross_body={"code": 0, "data": {"success": True}},
        owner_before=before_b,
        owner_after=after_b,
        owner_fresh=fresh_b,
    )
    decision = evaluate(evidence)
    assert decision.verdict is Verdict.CONFIRMED_PERSISTENT_STATE_CHANGE


def test_unsigned_transaction_without_state_change_is_not_a_bug():
    evidence = DifferentialEvidence(
        endpoint="/xapi/v1/sol/claiming",
        method="POST",
        identity=proof(),
        owner_baseline_status=200,
        owner_baseline_body={"raw_tx": "..."},
        cross_status=200,
        cross_body={"raw_tx": "..."},
        unsigned_transaction_only=True,
    )
    decision = evaluate(evidence)
    assert decision.verdict is Verdict.EXPECTED_TRANSACTION_BUILDER


def test_shared_session_forces_inconclusive_even_with_state_change():
    evidence = DifferentialEvidence(
        endpoint="/account/bind_wallet",
        method="POST",
        identity=proof(isolated=False),
        owner_baseline_status=200,
        owner_baseline_body={"code": 0},
        cross_status=200,
        cross_body={"code": 0},
        owner_before=snap("account_b", "shared", linked=[WALLET_B]),
        owner_after=snap("account_b", "shared", linked=[]),
        owner_fresh=snap("account_b", "shared", linked=[]),
    )
    decision = evaluate(evidence)
    assert decision.verdict is Verdict.INCONCLUSIVE
