"""Mock of the gmgn.ai auth-gated surface — models every endpoint from the
confirmed-findings report plus the incomplete MPC bind chain from
CRITICAL_FINDINGS.md.

Every endpoint has two modes:
  --mode hardened    ownership check on from_address / txn_id
  --mode vulnerable  no ownership check (the bug class we hypothesize)

Localhost only. Never touches gmgn.ai. Used to prove the takeover chain
against a synthetic model before writing the HackenProof submission.

Endpoints modeled:
  POST /tapi/v1/fourmeme/bind_invite          Finding 1 (persistent referral hijack)
  POST /tapi/v1/fourmeme/invite_info          Info surface (reads any wallet's state)
  POST /xapi/v1/bsc/flap/dividend_info        Finding 2 (info disclosure — BSC dividends)
  POST /tapi/v1/flap/dividend_claim           Finding 3 (auth bypass, blocked at signing)
  POST /xapi/v1/sol/claiming                  Finding 4 (unsigned raw_tx returned for non-owned)
  POST /tapi/v1/fourmeme/fee_claim            Finding 5 (auth bypass, fails at tx construction)
  POST /account/user_info                     Base account state (bot_bsc_address etc.)
  POST /account/wc_init                       NEW — mints txn_id (the missing link)
  POST /account/bind_wallet                   NEW — MPC bind endpoint (account-takeover target)
  POST /account/trade_token                   NEW — empty-wallet-address probe target
  GET  /.well-known/jwks.json                 JWKS surface for ES→HS confusion tests

Debug endpoints:
  GET  /mock/state                            Peek at the DB
  POST /mock/reset                            Reset the DB to seed state
  POST /mock/seed_extra                       Add a new user + wallet for multi-account tests
"""
from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from aiohttp import web

log = logging.getLogger("mock-gmgn")


# ============================================================
# DATABASE
# ============================================================

@dataclass
class MockDB:
    # user_id -> {chain -> set of wallet addresses they own}
    user_wallets: dict[str, dict[str, set[str]]] = field(default_factory=dict)
    # wallet_address -> invite_code that referred them (father)
    wallet_referrer: dict[str, str] = field(default_factory=dict)
    # invite_code -> user_id it belongs to
    code_owner: dict[str, str] = field(default_factory=dict)
    # user_id -> invite_code they issue
    user_code: dict[str, str] = field(default_factory=dict)
    # user_id -> {chain -> USD balance available to claim (dividend surface)}
    dividend_balance_usd: dict[str, dict[str, float]] = field(default_factory=dict)
    # user_id -> claimable fourmeme fee balance in wei
    fee_claim_balance: dict[str, int] = field(default_factory=dict)
    # txn_id -> {creator_user_id, target_wallet_address, chain, minted_at}
    # This is the critical structure — if the server never re-binds txn_id
    # to the actual wallet being bound, MPC takeover lands.
    pending_bind_txns: dict[str, dict[str, Any]] = field(default_factory=dict)
    # user_id -> {chain -> MPC-controlled bot wallet address}
    bot_wallets: dict[str, dict[str, str]] = field(default_factory=dict)
    # per-user invite count (father count)
    invite_count: dict[str, int] = field(default_factory=dict)
    # user_id -> list of DCA orders (mock trading-bot state)
    dca_orders: dict[str, list[dict]] = field(default_factory=dict)


def seed_db() -> MockDB:
    db = MockDB()
    # Two accounts, both owned by the reporter
    db.user_wallets["USER_A"] = {
        "bsc": {"0xAAAA000000000000000000000000000000000001"},
        "sol": {"AaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaA"},
    }
    db.user_wallets["USER_B"] = {
        "bsc": {"0xBBBB000000000000000000000000000000000002"},
        "sol": {"BbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbB"},
    }
    # Simulated third-party victim (represents a real trader whose wallet
    # the attacker wants to hijack — in the vulnerable model we prove
    # the takeover works; in hardened we prove it's blocked)
    db.user_wallets["VICTIM"] = {
        "bsc": {"0xCCCC000000000000000000000000000000000003"},
        "sol": {"CcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcC"},
    }
    db.bot_wallets["USER_A"] = {
        "bsc": "0xA0B0000000000000000000000000000000000001",
        "sol": "A0B0A0B0A0B0A0B0A0B0A0B0A0B0A0B0A0B0A0B0A0B",
    }
    db.bot_wallets["USER_B"] = {"bsc": "0xB0B0000000000000000000000000000000000002",
                                 "sol": "B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B"}
    db.bot_wallets["VICTIM"] = {"bsc": "0xC0C0000000000000000000000000000000000003",
                                 "sol": "C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C"}
    db.code_owner["ACODE1234567"] = "USER_A"
    db.code_owner["BCODE1234567"] = "USER_B"
    db.code_owner["VCODE1234567"] = "VICTIM"
    db.user_code["USER_A"] = "ACODE1234567"
    db.user_code["USER_B"] = "BCODE1234567"
    db.user_code["VICTIM"] = "VCODE1234567"
    # Non-zero dividend + fee balances so claim attempts have surface to grab
    db.dividend_balance_usd["USER_A"] = {"bsc": 12.34, "sol": 0.0}
    db.dividend_balance_usd["USER_B"] = {"bsc": 0.0, "sol": 0.0}
    db.dividend_balance_usd["VICTIM"] = {"bsc": 187.62, "sol": 40.11}
    db.fee_claim_balance["USER_A"] = 0
    db.fee_claim_balance["USER_B"] = 0
    db.fee_claim_balance["VICTIM"] = 5_000_000_000_000_000  # 0.005 BNB
    for uid in ("USER_A", "USER_B", "VICTIM"):
        db.invite_count[uid] = 0
        db.dca_orders[uid] = []
    return db


# ============================================================
# JWT DECODE (no signature verification — mock trusts the payload)
# ============================================================

def decode_jwt_payload(token: str) -> dict:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return {}
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        return payload
    except Exception:
        return {}


def get_user_id(request: web.Request) -> str | None:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    payload = decode_jwt_payload(auth[len("Bearer "):])
    # Support several shapes: data.user_id, top-level user_id, sub
    return (payload.get("data") or {}).get("user_id") \
        or payload.get("user_id") \
        or payload.get("sub")


def wallet_owned_by(db: MockDB, chain: str, wallet: str, user_id: str) -> bool:
    """Ownership predicate that hardened mode uses. Checks both linked wallets
    AND the MPC bot wallet for that chain."""
    linked = db.user_wallets.get(user_id, {}).get(chain, set())
    bot = db.bot_wallets.get(user_id, {}).get(chain, "")
    return wallet in linked or wallet == bot


# ============================================================
# HANDLERS
# ============================================================

def make_app(mode: str) -> web.Application:
    app = web.Application()
    app["mode"] = mode
    app["db"] = seed_db()

    def is_hardened() -> bool:
        return app["mode"] == "hardened"

    def require_auth(handler):
        async def wrapped(request: web.Request) -> web.Response:
            user_id = get_user_id(request)
            if not user_id:
                return web.json_response(
                    {"code": 40010000, "msg": "unauthorized"}, status=401,
                )
            return await handler(request, user_id)
        return wrapped

    # --------------------------------------------------------
    # FINDING 1: bind_invite (persistent referral hijack)
    # --------------------------------------------------------
    @require_auth
    async def bind_invite(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        chain = body.get("chain")
        from_address = body.get("from_address")
        invite_code = body.get("invite_code")
        if chain != "bsc" or not from_address or not invite_code:
            return web.json_response({"code": 40002000, "msg": "invalid argument"})

        db: MockDB = app["db"]
        if invite_code not in db.code_owner:
            return web.json_response({"code": 40002100, "msg": "invalid invite code"})

        if is_hardened():
            if not wallet_owned_by(db, chain, from_address, user_id):
                return web.json_response({
                    "code": 40300100,
                    "msg": "forbidden: from_address not owned by requester",
                })

        prior = db.wallet_referrer.get(from_address)
        db.wallet_referrer[from_address] = invite_code
        # Increment the code owner's invite count — the observable side-effect
        # from the report ("code owner's invite_count: 0 -> 1")
        owner_id = db.code_owner[invite_code]
        db.invite_count[owner_id] = db.invite_count.get(owner_id, 0) + 1

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "success": True,
                "from_address": from_address,
                "bound_to_code": invite_code,
                "chain": chain,
                "previous_referrer": prior,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # Info surface — invite_info (helps enumerate victim state)
    # --------------------------------------------------------
    @require_auth
    async def invite_info(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        chain = body.get("chain")
        from_address = body.get("from_address")
        db: MockDB = app["db"]

        # In hardened mode, only allow lookup of the requester's own wallets
        if is_hardened():
            if not wallet_owned_by(db, chain, from_address, user_id):
                return web.json_response({
                    "code": 40300101,
                    "msg": "forbidden: cannot query non-owned wallet",
                })

        # Look up which user owns this wallet, if any
        wallet_owner = None
        for uid, chains in db.user_wallets.items():
            if from_address in chains.get(chain, set()):
                wallet_owner = uid
                break
            if from_address == db.bot_wallets.get(uid, {}).get(chain, ""):
                wallet_owner = uid
                break

        if not wallet_owner:
            return web.json_response({"code": 500, "msg": "wallet not registered"})

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "referral_code": db.user_code.get(wallet_owner, ""),
                "invited_code": db.wallet_referrer.get(from_address, ""),
                "invite_count": db.invite_count.get(wallet_owner, 0),
                "invite_rate": 0.10,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # FINDING 2: dividend_info (info disclosure — BSC)
    # --------------------------------------------------------
    @require_auth
    async def dividend_info(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        from_address = body.get("from_address")
        db: MockDB = app["db"]

        if is_hardened():
            # BSC surface — check both linked and bot wallet
            if not wallet_owned_by(db, "bsc", from_address, user_id):
                return web.json_response({
                    "code": 40300102,
                    "msg": "forbidden: cannot read non-owned wallet dividends",
                })

        # Look up owner
        wallet_owner = None
        for uid, chains in db.user_wallets.items():
            if from_address in chains.get("bsc", set()) or \
               from_address == db.bot_wallets.get(uid, {}).get("bsc", ""):
                wallet_owner = uid
                break

        if not wallet_owner:
            return web.json_response({"code": 0, "data": {"total_usdt_value": "0", "list": []}})

        total = db.dividend_balance_usd.get(wallet_owner, {}).get("bsc", 0.0)
        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "total_usdt_value": f"{total:.6f}",
                "list": [{"symbol": "MOCKED", "amount_usdt": f"{total:.6f}"}],
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # FINDING 3: dividend_claim (auth bypass — issues order_id
    #            for non-owned wallet, blocked at signing tier)
    # --------------------------------------------------------
    @require_auth
    async def dividend_claim(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        chain = body.get("chain", "bsc")
        from_address = body.get("from_address")
        db: MockDB = app["db"]

        if is_hardened():
            if not wallet_owned_by(db, chain, from_address, user_id):
                return web.json_response({
                    "code": 40300103,
                    "msg": "forbidden: cannot claim on non-owned wallet",
                })

        # Vulnerable path: issue a real order_id, but tx build fails at
        # signing because MPC has no key for a non-owned wallet.
        # This models the observed "state: -10" behavior from the report.
        order_id = f"ord_{uuid.uuid4().hex[:16]}"
        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "order_id": order_id,
                "results": [{"state": -10, "err": "signing_key_absent"}],
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # FINDING 4: sol/claiming (returns pre-built raw_tx for non-owned
    #            wallet with sig zeroed — becomes broadcastable if
    #            a signing key ever leaks separately)
    # --------------------------------------------------------
    @require_auth
    async def sol_claiming(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        from_address = body.get("from_address")
        db: MockDB = app["db"]

        if is_hardened():
            if not wallet_owned_by(db, "sol", from_address, user_id):
                return web.json_response({
                    "code": 40300104,
                    "msg": "forbidden: cannot build claim tx for non-owned wallet",
                })

        # Build a fake Solana tx: 1 sig slot (64 zero bytes) + header + accounts
        sig_slots = 1
        header = bytes([sig_slots]) + bytes(sig_slots * 64)
        message = bytes([1, 0, 1]) + secrets.token_bytes(210)
        raw_tx = base64.b64encode(header + message).decode()
        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "raw_tx": raw_tx,
                "sig_slots": sig_slots,
                "signed": False,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # FINDING 5: fee_claim (auth bypass, fails at tx construction)
    # --------------------------------------------------------
    @require_auth
    async def fee_claim(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        chain = body.get("chain", "bsc")
        from_address = body.get("from_address")
        db: MockDB = app["db"]

        if is_hardened():
            if not wallet_owned_by(db, chain, from_address, user_id):
                return web.json_response({
                    "code": 40300105,
                    "msg": "forbidden: cannot claim fees on non-owned wallet",
                })

        # Auth passed. In the real system this returns ConstructTransactionErr
        # because the MPC has no signing material for a non-owned wallet.
        wallet_owner = None
        for uid, chains in db.user_wallets.items():
            if from_address in chains.get(chain, set()) or \
               from_address == db.bot_wallets.get(uid, {}).get(chain, ""):
                wallet_owner = uid
                break

        if wallet_owner != user_id:
            # Auth-layer passed but downstream fails
            return web.json_response({
                "code": 50003100,
                "msg": "ConstructTransactionErr",
                "_mock_note": f"MOCK/{app['mode'].upper()}: auth passed, tx build failed",
            })

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {"claim_amount_wei": db.fee_claim_balance.get(user_id, 0)},
        })

    # --------------------------------------------------------
    # /account/user_info — companion surface
    # --------------------------------------------------------
    @require_auth
    async def user_info(request: web.Request, user_id: str) -> web.Response:
        db: MockDB = app["db"]
        bot = db.bot_wallets.get(user_id, {})
        linked = db.user_wallets.get(user_id, {})
        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "user_id": user_id,
                "eth_address": "",  # TG-linked accounts have empty here
                "sol_address": "",
                "bot_bsc_address": bot.get("bsc", ""),
                "bot_sol_address": bot.get("sol", ""),
                "bot_eth_address": bot.get("eth", ""),
                "linked_bsc": sorted(linked.get("bsc", set())),
                "linked_sol": sorted(linked.get("sol", set())),
            },
        })

    # --------------------------------------------------------
    # /account/postNonce — mint a nonce + txn_id
    #
    # Extracted from gmgn-vendors-*.js:
    #   i.postNonce = function(e) { return Network.post(
    #     { url: `${hostConfig.account}/postNonce`, ... })
    #   }
    #
    # No mode difference — this is the pre-verify handshake step.
    # Returns a fresh nonce (client will ask wallet to sign it) and
    # a fresh txn_id (opaque server-side handle for the pending bind).
    # --------------------------------------------------------
    @require_auth
    async def post_nonce(request: web.Request, user_id: str) -> web.Response:
        db: MockDB = app["db"]
        txn_id = str(uuid.uuid4())
        nonce = secrets.token_hex(32)
        db.pending_bind_txns[txn_id] = {
            "user_id": user_id,
            "nonce": nonce,
            "verified": False,           # set at verify_wallet_signature time
            "verified_address": None,    # locked in hardened mode; left None in vulnerable
            "chain": None,
            "usage": None,
            "minted_at": time.time(),
        }
        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "txn_id": txn_id,
                "nonce": nonce,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /account/mfa/txn/v1/verify_wallet_signature — the mint-verify
    #
    # Extracted from gmgn-vendors-*.js:
    #   i.verifyWalletSignature = function(e, t) { return Network.post(
    #     { url: `${hostConfig.account}/mfa/txn/v1/verify_wallet_signature`,
    #       data: e, ... })
    #   }
    # Where `e` = { address, chain, usage, txn_id, signature }
    #
    # Hardened model: verifies sig(address, nonce), LOCKS
    # `verified_address = address` on the txn_id record.
    # bind_wallet will later reject if wallet_address != verified_address.
    #
    # Vulnerable model: verifies sig, marks verified=True, but does NOT
    # store which address was signed. bind_wallet trusts verified=True
    # alone. This is the class-A takeover surface.
    # --------------------------------------------------------
    @require_auth
    async def verify_wallet_signature(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        address = body.get("address")
        chain = body.get("chain")
        usage = body.get("usage")
        txn_id = body.get("txn_id")
        signature = body.get("signature")

        if not (address and txn_id and signature):
            return web.json_response({"code": 40002000, "msg": "invalid argument"})

        db: MockDB = app["db"]
        pending = db.pending_bind_txns.get(txn_id)
        if not pending:
            return web.json_response({"code": -109901, "msg": "invalid txn_id"})
        if pending["user_id"] != user_id:
            return web.json_response({"code": -101033, "msg": "txn owner mismatch"})

        # Mock sig validation: 0x-prefixed, ≥130 hex chars (65 bytes for ECDSA).
        # Real target verifies ecrecover(nonce, sig) == address.
        if not (isinstance(signature, str) and signature.startswith("0x")
                and len(signature) >= 130):
            return web.json_response({
                "code": 40010100, "msg": "invalid signature format",
            })

        pending["verified"] = True
        pending["chain"] = chain
        pending["usage"] = usage
        if is_hardened():
            # Lock the verified address into the txn_id record.
            pending["verified_address"] = address
        # In vulnerable mode we intentionally leave verified_address = None.

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "verified": True,
                "txn_id": txn_id,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /account/bind_wallet — the MPC takeover target
    #
    # Extracted from gmgn-vendors-*.js WalletBindSession.start():
    #   AccountApi.bindWallet({ ...e, txn_id: t.txn_id })
    #
    # `...e` is caller-controlled — wallet_address, chain, everything
    # except txn_id which comes from the verify step.
    #
    # Vulnerable model: takes any wallet_address, requires only
    #   pending.verified == True. Attacker signs with wallet_A, calls
    #   bind_wallet with wallet_V — takeover lands.
    # Hardened model: requires wallet_address == pending.verified_address.
    # --------------------------------------------------------
    @require_auth
    async def bind_wallet(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        txn_id = body.get("txn_id")
        wallet_address = body.get("wallet_address")
        chain = body.get("chain", "bsc")
        if not txn_id or not wallet_address:
            return web.json_response({"code": 40002000, "msg": "invalid argument"})

        db: MockDB = app["db"]
        pending = db.pending_bind_txns.get(txn_id)
        if not pending:
            return web.json_response({"code": -109901, "msg": "invalid txn_id"})
        if pending["user_id"] != user_id:
            return web.json_response({"code": -101033, "msg": "txn transaction result fail"})
        if not pending.get("verified"):
            return web.json_response({"code": 40010200, "msg": "txn not verified"})

        if is_hardened():
            if pending.get("verified_address") != wallet_address:
                return web.json_response({
                    "code": 40300200,
                    "msg": "forbidden: wallet_address does not match verified address on txn_id",
                    "_evidence": {
                        "verified_address": pending.get("verified_address"),
                        "requested_wallet": wallet_address,
                    },
                })

        # Bind the wallet to caller's MPC. In vulnerable mode this is the
        # takeover — user_id gains control over a wallet they never signed for.
        db.user_wallets.setdefault(user_id, {}).setdefault(chain, set()).add(wallet_address)
        # Consume the txn_id (single-use in real system)
        pending["consumed_at"] = time.time()

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "wallet_address": wallet_address,
                "chain": chain,
                "user_id": user_id,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /account/unbind_wallet — reverse operation, same IDOR class
    #
    # Extracted from gmgn-vendors-*.js:
    #   i.unbindWallet = function(e) { return Network.post({...
    #     url: `${hostConfig.account}/account/unbind_wallet`, data: e })
    #   }
    #   AccountApi.unbindWallet({ txn_id: t.txn_id })
    #
    # The client only passes txn_id, but the server presumably reads
    # wallet_address from the payload OR from the txn_id's verified_address.
    # Vulnerable case: server accepts a fresh txn_id + arbitrary
    # wallet_address, unbinds it from whoever has it (or from the caller).
    # Hardened case: requires verified_address match, same as bind_wallet.
    # --------------------------------------------------------
    @require_auth
    async def unbind_wallet(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        txn_id = body.get("txn_id")
        wallet_address = body.get("wallet_address")
        chain = body.get("chain", "bsc")
        if not txn_id:
            return web.json_response({"code": 40002000, "msg": "invalid argument"})

        db: MockDB = app["db"]
        pending = db.pending_bind_txns.get(txn_id)
        if not pending:
            return web.json_response({"code": -109901, "msg": "invalid txn_id"})
        if pending["user_id"] != user_id:
            return web.json_response({"code": -101033, "msg": "txn owner mismatch"})
        if not pending.get("verified"):
            return web.json_response({"code": 40010200, "msg": "txn not verified"})

        # Prefer explicit wallet_address; fall back to verified_address
        target = wallet_address or pending.get("verified_address")
        if not target:
            return web.json_response({"code": 40002000, "msg": "wallet_address required"})

        if is_hardened():
            if pending.get("verified_address") != target:
                return web.json_response({
                    "code": 40300201,
                    "msg": "forbidden: wallet_address does not match verified address",
                })

        removed_from = []
        # In vulnerable mode, hunt across ALL users and remove the wallet
        # from whichever bind list contains it. That models the worst case:
        # unbind operates on wallet_address alone without checking ownership.
        for uid, chains in db.user_wallets.items():
            chain_set = chains.get(chain, set())
            if target in chain_set:
                chain_set.discard(target)
                removed_from.append(uid)
        pending["consumed_at"] = time.time()

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "unbound_wallet": target,
                "chain": chain,
                "removed_from_users": removed_from,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /tapi/v1/trading_bot/dca_order/mul_wallet_same_create
    #
    # From bundle enumeration:
    #   /tapi/v1/trading_bot/dca_order/mul_wallet_same_create
    #   /tapi/v1/trading_bot/limit_order/mul_wallet_same_create
    #   /tapi/v1/trading_bot/smart_trade_v2/mul_wallet_same_create
    #
    # Same class of bug for all three — the endpoint name literally
    # says "same [operation] across multiple wallets in one call."
    # Modeling the DCA variant as representative.
    #
    # Vulnerable: server iterates over `wallets[]` and schedules a
    #   DCA for each without per-wallet ownership check.
    # Hardened: server per-wallet validates and rejects the entire
    #   batch if ANY wallet is not owned by caller.
    # --------------------------------------------------------
    @require_auth
    async def dca_mul_wallet_same_create(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        chain = body.get("chain", "bsc")
        wallets = body.get("wallets") or []
        token_address = body.get("token_address")
        amount = body.get("amount")
        interval_sec = body.get("interval_sec", 3600)
        if not wallets or not token_address or not amount:
            return web.json_response({"code": 40002000, "msg": "invalid argument"})

        db: MockDB = app["db"]
        if is_hardened():
            unauthorized = [
                w for w in wallets
                if not wallet_owned_by(db, chain, w, user_id)
            ]
            if unauthorized:
                return web.json_response({
                    "code": 40300300,
                    "msg": "forbidden: batch contains wallets not owned by requester",
                    "_evidence": {"unauthorized_wallets": unauthorized},
                })

        # Schedule DCA for every wallet in the batch — in vulnerable mode
        # this creates orders that drain victim wallets whenever they trade.
        created = []
        for w in wallets:
            order = {
                "order_id": f"dca_{uuid.uuid4().hex[:16]}",
                "wallet": w,
                "chain": chain,
                "token_address": token_address,
                "amount": amount,
                "interval_sec": interval_sec,
                "created_by_user_id": user_id,
                "created_at": time.time(),
            }
            db.dca_orders.setdefault(user_id, []).append(order)
            created.append(order["order_id"])

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "orders_created": len(created),
                "order_ids": created,
                "wallets": wallets,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /account/trade_token — the CRITICAL_FINDINGS Vector 7 surface
    #
    # The report notes trade_token validates wallet_address against
    # eth_address / sol_address (empty for TG-linked users) rather
    # than against bot_bsc_address (MPC-populated). Test what happens
    # when wallet_address is "", null, missing, 0x0, or victim's.
    # --------------------------------------------------------
    @require_auth
    async def trade_token(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        wallet_address = body.get("wallet_address")
        chain = body.get("chain", "bsc")
        db: MockDB = app["db"]

        if is_hardened():
            # Hardened: allow if wallet_address matches EITHER linked OR
            # bot address. Empty / null is rejected.
            if not wallet_address:
                return web.json_response({
                    "code": 40010300,
                    "msg": "wallet_address required",
                })
            if not wallet_owned_by(db, chain, wallet_address, user_id):
                return web.json_response({
                    "code": 40300106,
                    "msg": "forbidden: wallet_address not owned",
                })
        else:
            # Vulnerable path modeled: validator checks against linked
            # (eth_address/sol_address) which are empty. Empty match =
            # passes validation. Vector 7 lands.
            linked = db.user_wallets.get(user_id, {}).get(chain, set())
            if wallet_address in linked:
                pass  # matches an owned wallet — fine
            elif wallet_address in ("", None, "0x0", "0x" + "00" * 20):
                # Vector 7 hypothesis: empty match is treated as valid,
                # server proceeds and uses... what? Model says it falls
                # through to bot_wallet, i.e. attacker trades from
                # their own MPC unrestricted (or worse, some default).
                wallet_address = db.bot_wallets.get(user_id, {}).get(chain, "")
            # else: any explicit non-owned wallet — model rejects
            elif not wallet_owned_by(db, chain, wallet_address, user_id):
                return web.json_response({
                    "code": 40300106,
                    "msg": "wallet_address not linked",
                })

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "wallet_address_used": wallet_address,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /tapi/v1/router/approve_address — HIGH-SEVERITY IDOR surface
    #
    # From bundle: /tapi/v1/router/approve_address (1 hit)
    #
    # Sets an ERC-20 approval — {from_address, token_address, spender,
    # amount, chain}. If server accepts non-owned from_address and
    # constructs an approval tx signed by the MPC (or hands back a
    # pre-built tx like sol/claiming does for F4), attacker can either:
    #   a) confirm the auth-bypass at the API tier (F3-shape) OR
    #   b) if MPC ever signs, land an unlimited approval on victim's
    #      wallet toward an attacker-controlled spender.
    # --------------------------------------------------------
    @require_auth
    async def router_approve_address(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        chain = body.get("chain", "bsc")
        from_address = body.get("from_address")
        token_address = body.get("token_address")
        spender = body.get("spender")
        amount = body.get("amount", "0")
        if not all([from_address, token_address, spender]):
            return web.json_response({"code": 40002000, "msg": "invalid argument"})

        db: MockDB = app["db"]
        if is_hardened():
            if not wallet_owned_by(db, chain, from_address, user_id):
                return web.json_response({
                    "code": 40300400,
                    "msg": "forbidden: cannot set approval on non-owned wallet",
                })

        # Auth passed. In real system this either (a) returns a pre-built
        # tx like sol/claiming, or (b) fails at MPC signing since server
        # has no key for a non-owned wallet.
        wallet_owner = None
        for uid, chains in db.user_wallets.items():
            if from_address in chains.get(chain, set()) or \
               from_address == db.bot_wallets.get(uid, {}).get(chain, ""):
                wallet_owner = uid
                break
        if wallet_owner != user_id:
            return web.json_response({
                "code": 50003100,
                "msg": "ConstructTransactionErr",
                "_mock_note": f"MOCK/{app['mode'].upper()}: auth passed, "
                              f"MPC signing blocked",
            })

        approval_tx = f"approve_{uuid.uuid4().hex[:16]}"
        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "tx_hash": approval_tx,
                "token_address": token_address,
                "spender": spender,
                "amount": amount,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /tapi/v1/router/allowance — info-disclosure surface
    # --------------------------------------------------------
    @require_auth
    async def router_allowance(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        chain = body.get("chain", "bsc")
        from_address = body.get("from_address")
        token_address = body.get("token_address")
        spender = body.get("spender")
        if not all([from_address, token_address, spender]):
            return web.json_response({"code": 40002000, "msg": "invalid argument"})

        db: MockDB = app["db"]
        if is_hardened():
            if not wallet_owned_by(db, chain, from_address, user_id):
                return web.json_response({
                    "code": 40300401,
                    "msg": "forbidden: cannot read allowance for non-owned wallet",
                })

        # In vulnerable mode, return a fake but plausible allowance value
        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "allowance": "115792089237316195423570985008687907853269984665640564039457584007913129639935",  # max uint256
                "token_address": token_address,
                "spender": spender,
                "wallet": from_address,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /tapi/v1/router/route_simulate_tx — swap simulation surface
    # --------------------------------------------------------
    @require_auth
    async def router_route_simulate_tx(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        chain = body.get("chain", "bsc")
        from_address = body.get("from_address")
        if not from_address:
            return web.json_response({"code": 40002000, "msg": "invalid argument"})

        db: MockDB = app["db"]
        if is_hardened():
            if not wallet_owned_by(db, chain, from_address, user_id):
                return web.json_response({
                    "code": 40300402,
                    "msg": "forbidden: cannot simulate for non-owned wallet",
                })

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "gas_estimate": "150000",
                "route": {"legs": [{"pool": "0xdead...beef", "fee_bps": 30}]},
                "wallet": from_address,
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /tapi/v1/swap_native_order — direct swap execution surface
    #
    # From bundle: /tapi/v1/swap_native_order (2 hits)
    # Also seen: /tapi/v1/swap_cross_chain_order (in verifyWalletSignature
    # window — cross-chain variant, same class).
    # --------------------------------------------------------
    @require_auth
    async def swap_native_order(request: web.Request, user_id: str) -> web.Response:
        body = await request.json()
        chain = body.get("chain", "bsc")
        from_address = body.get("from_address")
        if not from_address:
            return web.json_response({"code": 40002000, "msg": "invalid argument"})

        db: MockDB = app["db"]
        if is_hardened():
            if not wallet_owned_by(db, chain, from_address, user_id):
                return web.json_response({
                    "code": 40300403,
                    "msg": "forbidden: cannot submit swap for non-owned wallet",
                })

        wallet_owner = None
        for uid, chains in db.user_wallets.items():
            if from_address in chains.get(chain, set()) or \
               from_address == db.bot_wallets.get(uid, {}).get(chain, ""):
                wallet_owner = uid
                break
        if wallet_owner != user_id:
            return web.json_response({
                "code": 50003100,
                "msg": "ConstructTransactionErr",
                "_mock_note": f"MOCK/{app['mode'].upper()}: auth passed, "
                              f"downstream MPC signing blocked",
            })

        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "order_id": f"swap_{uuid.uuid4().hex[:16]}",
                "_mock_note": f"MOCK/{app['mode'].upper()}",
            },
        })

    # --------------------------------------------------------
    # /tapi/v1/trading_bot/{limit_order,smart_trade_v2}/mul_wallet_same_create
    #
    # Same class as the DCA variant already modeled — factored via a
    # closure so we don't repeat the handler body twice.
    # --------------------------------------------------------
    def _make_mul_wallet_handler(order_kind: str):
        @require_auth
        async def handler(request: web.Request, user_id: str) -> web.Response:
            body = await request.json()
            chain = body.get("chain", "bsc")
            wallets = body.get("wallets") or []
            if not wallets:
                return web.json_response({"code": 40002000, "msg": "wallets[] required"})

            db: MockDB = app["db"]
            if is_hardened():
                unauthorized = [
                    w for w in wallets
                    if not wallet_owned_by(db, chain, w, user_id)
                ]
                if unauthorized:
                    return web.json_response({
                        "code": 40300300,
                        "msg": f"forbidden: {order_kind} batch contains "
                                f"wallets not owned by requester",
                        "_evidence": {"unauthorized_wallets": unauthorized},
                    })

            created = []
            for w in wallets:
                oid = f"{order_kind[:3]}_{uuid.uuid4().hex[:16]}"
                db.dca_orders.setdefault(user_id, []).append({
                    "order_id": oid, "kind": order_kind, "wallet": w,
                    "chain": chain, "created_by_user_id": user_id,
                    "created_at": time.time(),
                })
                created.append(oid)

            return web.json_response({
                "code": 0, "msg": "success",
                "data": {
                    "order_kind": order_kind,
                    "orders_created": len(created),
                    "order_ids": created,
                    "wallets": wallets,
                    "_mock_note": f"MOCK/{app['mode'].upper()}",
                },
            })
        return handler

    limit_mul_wallet = _make_mul_wallet_handler("limit_order")
    smart_trade_mul_wallet = _make_mul_wallet_handler("smart_trade_v2")

    # --------------------------------------------------------
    # JWKS surface for ES256 → HS256 confusion probe
    # --------------------------------------------------------
    async def jwks(request: web.Request) -> web.Response:
        # A dummy P-256 public key (base64url of curve point). In the
        # real target this would be the actual signing key. Available
        # for structural probes without needing auth.
        return web.json_response({
            "keys": [{
                "kty": "EC", "crv": "P-256", "use": "sig",
                "alg": "ES256", "kid": "gmgn-signer-2026-07",
                "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
            }]
        })

    # --------------------------------------------------------
    # DEBUG helpers
    # --------------------------------------------------------
    async def inspect_state(request: web.Request) -> web.Response:
        db: MockDB = app["db"]
        return web.json_response({
            "mode": app["mode"],
            "user_wallets": {
                uid: {c: sorted(w) for c, w in chains.items()}
                for uid, chains in db.user_wallets.items()
            },
            "wallet_referrer": db.wallet_referrer,
            "code_owner": db.code_owner,
            "user_code": db.user_code,
            "invite_count": db.invite_count,
            "bot_wallets": db.bot_wallets,
            "dividend_balance_usd": db.dividend_balance_usd,
            "fee_claim_balance": db.fee_claim_balance,
            "pending_bind_txns": db.pending_bind_txns,
        })

    async def reset_state(request: web.Request) -> web.Response:
        app["db"] = seed_db()
        return web.json_response({"ok": True, "mode": app["mode"]})

    # --------------------------------------------------------
    # ROUTES
    # --------------------------------------------------------
    app.router.add_post("/tapi/v1/fourmeme/bind_invite", bind_invite)
    app.router.add_post("/tapi/v1/fourmeme/invite_info", invite_info)
    app.router.add_post("/xapi/v1/bsc/flap/dividend_info", dividend_info)
    app.router.add_post("/tapi/v1/flap/dividend_claim", dividend_claim)
    app.router.add_post("/xapi/v1/sol/claiming", sol_claiming)
    app.router.add_post("/tapi/v1/fourmeme/fee_claim", fee_claim)
    app.router.add_post("/account/user_info", user_info)
    app.router.add_post("/account/postNonce", post_nonce)
    app.router.add_post("/account/mfa/txn/v1/verify_wallet_signature", verify_wallet_signature)
    app.router.add_post("/account/bind_wallet", bind_wallet)
    app.router.add_post("/account/unbind_wallet", unbind_wallet)
    app.router.add_post("/account/trade_token", trade_token)
    app.router.add_post("/tapi/v1/trading_bot/dca_order/mul_wallet_same_create",
                         dca_mul_wallet_same_create)
    app.router.add_post("/tapi/v1/trading_bot/limit_order/mul_wallet_same_create",
                         limit_mul_wallet)
    app.router.add_post("/tapi/v1/trading_bot/smart_trade_v2/mul_wallet_same_create",
                         smart_trade_mul_wallet)
    app.router.add_post("/tapi/v1/router/approve_address", router_approve_address)
    app.router.add_post("/tapi/v1/router/allowance", router_allowance)
    app.router.add_post("/tapi/v1/router/route_simulate_tx", router_route_simulate_tx)
    app.router.add_post("/tapi/v1/swap_native_order", swap_native_order)
    app.router.add_get("/.well-known/jwks.json", jwks)
    app.router.add_get("/mock/state", inspect_state)
    app.router.add_post("/mock/reset", reset_state)
    return app


# ============================================================
# TOKEN FORGERY (mock only — the mock trusts payload, so we can
# generate tokens for any user_id without signing keys)
# ============================================================

def mint_mock_token(user_id: str, minutes: int = 30) -> str:
    """Produce a JWT the mock will accept for `user_id`. Real gmgn tokens
    are ES256-signed and reject unsigned tokens; the mock trusts payload
    only. This is fine — we're testing authorization logic, not signature
    verification."""
    now = int(time.time())
    header = {"alg": "ES256", "typ": "JWT"}
    payload = {
        "aud": "gmgn.ai/access",
        "data": {
            "user_id": user_id,
            "client_id": f"gmgn_web_mock",
            "device_id": str(uuid.uuid4()),
            "app": "gmgn",
            "platform": "web",
        },
        "iat": now, "nbf": now, "exp": now + minutes * 60,
        "iss": "gmgn.ai/signer",
        "jti": str(uuid.uuid4()),
        "sub": "gmgn.ai/access",
        "user_id": user_id,
        "ver": "1.0",
    }
    def b64u(d: dict) -> str:
        return base64.urlsafe_b64encode(
            json.dumps(d, separators=(",", ":")).encode()
        ).rstrip(b"=").decode()
    return f"{b64u(header)}.{b64u(payload)}.mock_sig_no_verification"


# ============================================================
# ENTRY
# ============================================================

def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=("hardened", "vulnerable"), default="vulnerable")
    p.add_argument("--port", type=int, default=int(os.environ.get("MOCK_PORT", "8811")))
    args = p.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    app = make_app(args.mode)
    log.info("mock-gmgn listening on http://127.0.0.1:%d  mode=%s",
              args.port, args.mode)
    log.info("mock tokens (paste into Authorization: Bearer <token>):")
    for uid in ("USER_A", "USER_B", "VICTIM"):
        log.info("  %s: %s", uid, mint_mock_token(uid))
    web.run_app(app, host="127.0.0.1", port=args.port, print=None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
