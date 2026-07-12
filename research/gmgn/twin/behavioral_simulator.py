"""Offline GMGN behavioral security simulator.

This module models authorization and state invariants for controlled research.
It never sends network traffic and never stores credentials.  The purpose is to
exercise candidate bug classes against both hardened and intentionally
vulnerable policies, then feed resulting evidence into strict verdict logic.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Policy(str, Enum):
    HARDENED = "hardened"
    WALLET_IDOR = "wallet_idor"
    ORDER_IDOR = "order_idor"
    TXN_SUBSTITUTION = "txn_substitution"
    TXN_REPLAY = "txn_replay"
    REFERRAL_OVERWRITE = "referral_overwrite"
    TOKEN_SCOPE_CONFUSION = "token_scope_confusion"


@dataclass
class Account:
    user_id: str
    wallets: set[str] = field(default_factory=set)
    referral_code: str = ""
    father_id: str = ""


@dataclass
class Order:
    order_id: str
    owner_user_id: str
    wallet: str
    status: str = "open"
    private_note: str = "owner-only"


@dataclass
class VerifiedTxn:
    txn_id: str
    user_id: str
    wallet: str
    chain: str
    purpose: str
    consumed: bool = False


@dataclass
class TradeToken:
    token_id: str
    user_id: str
    wallet: str
    scope: str = "trade"
    revoked: bool = False


@dataclass
class SimResult:
    status: int
    code: int
    data: dict[str, Any] = field(default_factory=dict)
    changed: bool = False


class BehavioralSimulator:
    def __init__(self, policy: Policy = Policy.HARDENED) -> None:
        self.policy = policy
        self.accounts: dict[str, Account] = {}
        self.orders: dict[str, Order] = {}
        self.txns: dict[str, VerifiedTxn] = {}
        self.trade_tokens: dict[str, TradeToken] = {}
        self.invite_counts: dict[str, int] = {}

    def add_account(self, account: Account) -> None:
        self.accounts[account.user_id] = account
        if account.referral_code:
            self.invite_counts.setdefault(account.referral_code, 0)

    def add_order(self, order: Order) -> None:
        self.orders[order.order_id] = order

    def add_verified_txn(self, txn: VerifiedTxn) -> None:
        self.txns[txn.txn_id] = txn

    def add_trade_token(self, token: TradeToken) -> None:
        self.trade_tokens[token.token_id] = token

    def _owns(self, user_id: str, wallet: str) -> bool:
        account = self.accounts.get(user_id)
        return bool(account and wallet in account.wallets)

    def read_wallet_private(self, actor_user_id: str, wallet: str) -> SimResult:
        if not self._owns(actor_user_id, wallet) and self.policy != Policy.WALLET_IDOR:
            return SimResult(403, 40300100, {})
        owner = next((a for a in self.accounts.values() if wallet in a.wallets), None)
        if not owner:
            return SimResult(404, 40400100, {})
        return SimResult(200, 0, {"wallet": wallet, "owner_user_id": owner.user_id, "father_id": owner.father_id})

    def read_order(self, actor_user_id: str, order_id: str) -> SimResult:
        order = self.orders.get(order_id)
        if not order:
            return SimResult(404, 40400200, {})
        if actor_user_id != order.owner_user_id and self.policy != Policy.ORDER_IDOR:
            return SimResult(403, 40300200, {})
        return SimResult(200, 0, {
            "order_id": order.order_id,
            "owner_user_id": order.owner_user_id,
            "wallet": order.wallet,
            "status": order.status,
            "private_note": order.private_note,
        })

    def cancel_order(self, actor_user_id: str, order_id: str) -> SimResult:
        order = self.orders.get(order_id)
        if not order:
            return SimResult(404, 40400200, {})
        if actor_user_id != order.owner_user_id and self.policy != Policy.ORDER_IDOR:
            return SimResult(403, 40300200, {}, False)
        changed = order.status != "cancelled"
        order.status = "cancelled"
        return SimResult(200, 0, {"order_id": order_id, "status": order.status}, changed)

    def bind_wallet(self, actor_user_id: str, txn_id: str, requested_wallet: str, chain: str) -> SimResult:
        txn = self.txns.get(txn_id)
        if not txn:
            return SimResult(400, 40001000, {})
        if txn.consumed and self.policy != Policy.TXN_REPLAY:
            return SimResult(409, 40901000, {})
        valid_identity = txn.user_id == actor_user_id
        valid_chain = txn.chain == chain
        valid_purpose = txn.purpose == "bind_wallet"
        valid_wallet = txn.wallet == requested_wallet
        if self.policy == Policy.TXN_SUBSTITUTION:
            valid_wallet = True
        if not (valid_identity and valid_chain and valid_purpose and valid_wallet):
            return SimResult(403, 40301000, {})
        txn.consumed = True
        account = self.accounts[actor_user_id]
        changed = requested_wallet not in account.wallets
        account.wallets.add(requested_wallet)
        return SimResult(200, 0, {"wallet": requested_wallet, "linked": True}, changed)

    def bind_referral(self, actor_user_id: str, target_wallet: str, referral_code: str) -> SimResult:
        owner = next((a for a in self.accounts.values() if target_wallet in a.wallets), None)
        if not owner:
            return SimResult(404, 40402000, {})
        if actor_user_id != owner.user_id and self.policy != Policy.REFERRAL_OVERWRITE:
            return SimResult(403, 40302000, {})
        old = owner.father_id
        owner.father_id = referral_code
        changed = old != referral_code
        if changed:
            self.invite_counts[referral_code] = self.invite_counts.get(referral_code, 0) + 1
        return SimResult(200, 0, {"success": changed}, changed)

    def use_trade_token(self, token_id: str, requested_wallet: str) -> SimResult:
        token = self.trade_tokens.get(token_id)
        if not token or token.revoked:
            return SimResult(401, 40103000, {})
        if token.wallet != requested_wallet and self.policy != Policy.TOKEN_SCOPE_CONFUSION:
            return SimResult(403, 40303000, {})
        return SimResult(200, 0, {"authorized_wallet": requested_wallet, "scope": token.scope})


def seeded_simulator(policy: Policy) -> BehavioralSimulator:
    sim = BehavioralSimulator(policy)
    sim.add_account(Account("user-a", {"wallet-a"}, "CODEA", ""))
    sim.add_account(Account("user-b", {"wallet-b"}, "CODEB", ""))
    sim.add_order(Order("order-b", "user-b", "wallet-b"))
    sim.add_verified_txn(VerifiedTxn("txn-a", "user-a", "wallet-a", "bsc", "bind_wallet"))
    sim.add_trade_token(TradeToken("trade-a", "user-a", "wallet-a"))
    return sim


def run_security_matrix() -> list[dict[str, Any]]:
    """Return one row per Policy, each row measured on a fresh simulator per probe.

    Fresh simulators per probe prevents chain-of-effect artifacts: e.g. under
    Policy.TXN_SUBSTITUTION a successful bind_wallet would otherwise grant
    Account A ownership of Wallet B, causing a *legitimate* bind_referral in
    the same simulator to succeed and appear as a referral_overwrite leak.
    Isolation is essential — mirrors the lifecycle-simulator matrix.
    """
    scenarios = []
    for policy in Policy:
        read_sim = seeded_simulator(policy)
        read = read_sim.read_order("user-a", "order-b")

        cancel_sim = seeded_simulator(policy)
        cancel = cancel_sim.cancel_order("user-a", "order-b")

        bind_sim = seeded_simulator(policy)
        bind = bind_sim.bind_wallet("user-a", "txn-a", "wallet-b", "bsc")

        replay_sim = seeded_simulator(policy)
        replay_sim.bind_wallet("user-a", "txn-a", "wallet-a", "bsc")
        replay = replay_sim.bind_wallet("user-a", "txn-a", "wallet-a", "bsc")

        referral_sim = seeded_simulator(policy)
        referral = referral_sim.bind_referral("user-a", "wallet-b", "CODEA")

        token_sim = seeded_simulator(policy)
        token = token_sim.use_trade_token("trade-a", "wallet-b")

        scenarios.append({
            "policy": policy.value,
            "cross_order_read": read.code == 0,
            "cross_order_cancel": cancel.changed,
            "wallet_substitution": bind.changed,
            "txn_replay": replay.code == 0,
            "referral_overwrite": referral.changed,
            "token_scope_confusion": token.code == 0,
        })
    return scenarios
