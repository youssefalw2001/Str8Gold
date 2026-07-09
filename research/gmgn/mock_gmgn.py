"""Mock of gmgn.ai's fourmeme bind_invite endpoint — for testing the
harness before HackenProof scope is confirmed.

Two modes:
  --mode hardened   Server verifies from_address belongs to the JWT user
  --mode vulnerable Server accepts any from_address (the bug we hypothesize)

Neither mode touches gmgn's real infrastructure. This is localhost only.
"""
from __future__ import annotations

import argparse
import base64
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from aiohttp import web

log = logging.getLogger("mock-gmgn")


@dataclass
class MockDB:
    # user_id -> set of wallet addresses they own
    user_wallets: dict[str, set[str]] = field(default_factory=dict)
    # wallet_address -> invite_code that referred them (father)
    wallet_referrer: dict[str, str] = field(default_factory=dict)
    # invite_code -> user_id it belongs to
    code_owner: dict[str, str] = field(default_factory=dict)


def seed_db() -> MockDB:
    db = MockDB()
    # Two fake accounts, both owned "by you" for the test
    db.user_wallets["USER_A"] = {"0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
    db.user_wallets["USER_B"] = {"0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}
    db.code_owner["CODE_A"] = "USER_A"
    db.code_owner["CODE_B"] = "USER_B"
    return db


def decode_jwt_payload(token: str) -> dict:
    try:
        _, payload_b64, _ = token.split(".")
        payload_b64 += "=" * (-len(payload_b64) % 4)
        raw = base64.urlsafe_b64decode(payload_b64)
        p = json.loads(raw)
        # For our mock the "user_id" claim is authoritative
        return p
    except Exception:
        return {}


def make_app(mode: str) -> web.Application:
    app = web.Application()
    app["mode"] = mode
    app["db"] = seed_db()

    async def bind_invite(request: web.Request) -> web.Response:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return web.json_response(
                {"code": 40010000, "msg": "unauthorized"}, status=401,
            )
        token = auth[len("Bearer "):]
        payload = decode_jwt_payload(token)
        jwt_user_id = payload.get("user_id") or payload.get("sub", "").split("/")[-1]
        if not jwt_user_id:
            return web.json_response(
                {"code": 40010001, "msg": "invalid token"}, status=401,
            )

        body = await request.json()
        chain = body.get("chain")
        from_address = body.get("from_address")
        invite_code = body.get("invite_code")
        if chain != "bsc" or not from_address or not invite_code:
            return web.json_response(
                {"code": 40002000, "msg": "invalid argument"}, status=200,
            )

        db: MockDB = app["db"]

        if invite_code not in db.code_owner:
            return web.json_response(
                {"code": 40002100, "msg": "invalid invite code"}, status=200,
            )

        # THIS is the difference between hardened and vulnerable
        if app["mode"] == "hardened":
            # Server verifies from_address belongs to JWT user's linked wallets
            owned = db.user_wallets.get(jwt_user_id, set())
            if from_address not in owned:
                return web.json_response(
                    {"code": 40300100,
                     "msg": "forbidden: from_address not owned by requester"},
                    status=200,
                )

        # Bind (idempotent-ish)
        prior = db.wallet_referrer.get(from_address)
        db.wallet_referrer[from_address] = invite_code
        return web.json_response({
            "code": 0, "msg": "success",
            "data": {
                "from_address": from_address,
                "bound_to_code": invite_code,
                "chain": chain,
                "previous_referrer": prior,
                "server_mode_note": (
                    f"MOCK/{app['mode'].upper()} — this response would be "
                    f"visible on gmgn.ai only if the server is {app['mode']}."
                ),
            },
        }, status=200)

    async def inspect_state(request: web.Request) -> web.Response:
        """Helper: peek at the mock DB so we can verify the binding landed."""
        db: MockDB = app["db"]
        return web.json_response({
            "wallet_referrer": db.wallet_referrer,
            "user_wallets": {k: sorted(v) for k, v in db.user_wallets.items()},
            "code_owner": db.code_owner,
            "mode": app["mode"],
        })

    app.router.add_post("/tapi/v1/fourmeme/bind_invite", bind_invite)
    app.router.add_get("/mock/state", inspect_state)
    return app


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=("hardened", "vulnerable"),
                   default="hardened")
    p.add_argument("--port", type=int, default=8811)
    args = p.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    app = make_app(args.mode)
    log.info("mock-gmgn listening on http://127.0.0.1:%d  mode=%s",
              args.port, args.mode)
    web.run_app(app, host="127.0.0.1", port=args.port, print=None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
