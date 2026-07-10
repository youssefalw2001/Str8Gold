# research/gmgn — HackenProof engagement toolkit

**→ Continuing this work from a fresh session? Read
[`HANDOFF.md`](./HANDOFF.md) first.** It contains the current state,
immediate action queue, design decisions, and a bootstrap prompt for any
AI assistant.

Active research against **gmgn.ai** under the HackenProof
[GMGN Web & Mobile Vulnerability Bounty](https://hackenproof.com/programs/gmgn-web-and-mobile)
program. Documents the full workflow — discovery, mock-proof, live confirmation,
and submission.

**Vulnerability class:** Broken Access Control (OWASP A01:2021) — every
finding shares one root cause: the server validates the JWT but does not
validate that the wallet-identity parameter in the request body belongs
to the JWT-authenticated caller.

---

## Security note — READ FIRST

**Never commit these files:**

- `secrets.local.json` — live tokens + wallet addresses
- `cookies.json` — live session cookies
- `token.txt` — live JWT
- `attack_scripts/live_evidence_*.json` — full req/resp with live tokens
- `attack_scripts/mock_evidence.json` — regenerated locally, not source
- `recon_output/` — raw bundle grep output

`.gitignore` at the repo root covers all of the above. Shape templates
(`secrets.example.json`, `cookies.example.json`, `token.example.txt`)
are the versions safe to commit.

Cookie extraction:
1. Log in to gmgn.ai
2. F12 → Application → Cookies → `.gmgn.ai`
3. Export or copy cookies into `cookies.json` (matching `cookies.example.json` shape)

Token extraction:
1. F12 → Network → any XHR to `/defi/quotation/v1/*`
2. Copy the full `Authorization: Bearer <TOKEN>` value
3. Paste the JWT (three dot-separated segments) into `token.txt`

Two-account confirmation config:
1. Copy `secrets.example.json` to `secrets.local.json`
2. Fill in TWO gmgn tokens (both accounts you own)
3. Fill in TWO wallet addresses (both wallets you control keys for)

---

## Findings status

### CONFIRMED on real target (5 — submittable now)

| # | Endpoint | What happens | Evidence file |
|---|---|---|---|
| F1 | `POST /tapi/v1/fourmeme/bind_invite` | Attacker binds any BSC wallet to their referral code. `invite_count` on code owner increments; persistent across sessions. | `findings/2026-07-10_confirmed_findings.md` |
| F2 | `POST /xapi/v1/bsc/flap/dividend_info` (+ 3 more) | Server returns dividend/referral/cashback state for arbitrary non-owned wallet. | `findings/2026-07-10_confirmed_findings.md` |
| F3 | `POST /tapi/v1/flap/dividend_claim` | Server issues `order_id` for claim on non-owned wallet. Tx fails at signing (`state: -10`). | `findings/2026-07-10_confirmed_findings.md` |
| F4 | `POST /xapi/v1/sol/claiming` | Server returns pre-built 278-byte Solana raw_tx with sig zeroed for non-owned wallet. | `findings/2026-07-10_confirmed_findings.md` |
| F5 | `POST /tapi/v1/fourmeme/fee_claim` | Auth passes; downstream returns `ConstructTransactionErr` (50003100). | `findings/2026-07-10_confirmed_findings.md` |

### Mock-proven — pending live confirmation (10)

| Class | Endpoint(s) | Class description | Confirmation harness |
|---|---|---|---|
| A | `postNonce` → `verify_wallet_signature` → `bind_wallet` | MPC bind chain takeover (attacker gains MPC control over non-owned wallet) | `attack_scripts/confirmation_two_account.py` |
| A′ | `unbind_wallet` | Reverse-direction — unbind non-owned wallet from account_b | `attack_scripts/confirmation_full_suite.py --probe A_prime` |
| C-dca | `dca_order/mul_wallet_same_create` | Batch DCA orders across wallet list — no per-wallet ownership check | `--probe C_dca` |
| C-limit | `limit_order/mul_wallet_same_create` | Same for limit orders | `--probe C_limit` |
| C-smart | `smart_trade_v2/mul_wallet_same_create` | Same for smart trades | `--probe C_smart` |
| D | `/tapi/v1/router/approve_address` | Approval set on non-owned wallet (burn-addr spender + 1 wei = economically null test) | `--probe D` |
| D′ | `/tapi/v1/router/allowance` | Read allowance state on non-owned wallet (read-only) | `--probe D_prime` |
| D″ | `/tapi/v1/router/route_simulate_tx` | Simulate swap on non-owned wallet (read-only) | `--probe D_dprime` |
| E | `/tapi/v1/swap_native_order` | Submit swap from non-owned wallet (self-swap of 1 wei = safe) | `--probe E` |
| V7 | `/account/trade_token` | Server accepts empty/null wallet_address | `--probe V7` |

---

## Submissions

```
submissions/
├── 2026-07-09_response_integrity_referral_bind.md   ← earlier F1 write-up
├── 2026-07-10_finding_1_bind_invite_idor.md          ← F1 draft (this session)
└── 2026-07-10_finding_2_info_disclosure.md           ← F2 draft (this session)
```

**Submit F1 + F2 to HackenProof immediately** — evidence already exists
in `findings/2026-07-10_confirmed_findings.md` and
`gmgn_confirm_results.json`. Redact live JWTs before submission (the
drafts include `<JWT_A>` placeholders).

F3–F5 submissions to be drafted from the same evidence file. Class A/A′/C/D/E/V7
submissions to be drafted only after the corresponding probe returns
`CONFIRMED` on the real target.

---

## Files

```
Discovery & recon (unauthenticated)
├── static_recon.py                 well-known + bundle URLs + endpoint grep
├── bundle_grep.py                  client-side call-site extractor (200-char windows)
└── recon_output/                   (gitignored) raw grep JSON

Mock server (localhost only, zero network egress outside 127.0.0.1)
├── mock_gmgn.py                    16 endpoints, 2 modes (hardened/vulnerable)
├── demo_both_modes.py              earlier end-to-end mock demo

PoC harness (mock-only)
└── attack_scripts/mpc_takeover_poc.py    15 probes against mock

Live-target confirmation (requires ownership attestation)
├── attack_scripts/confirmation_two_account.py    Class A — browser-assisted
├── attack_scripts/confirmation_full_suite.py     Classes A′/C×3/D/D′/D″/E/V7

Config
├── secrets.example.json           template — copy to secrets.local.json
├── cookies.example.json           template — copy to cookies.json
├── token.example.txt              template — copy to token.txt

Earlier working scripts
├── probe.py                        170-token signal extraction
├── analyze.py                      probe.py output analyzer
├── dump_shape.py                   endpoint discovery helper
├── fourmeme_idor_test.py           older F1 harness (superseded)

Reference
├── hackenproof_report_template.md  submission template
├── findings/                       evidence + confirmation traces
└── submissions/                    HackenProof submission drafts
```

---

## Workflow — how to use this toolkit

### Step 0 — Verify environment

```bash
# Confirm mock server works end-to-end
python attack_scripts/mpc_takeover_poc.py --embedded
# → prints 15-probe table, all should show PASS in both modes
```

### Step 1 — Static recon (unauth'd, run once per program cycle)

```bash
python static_recon.py
python bundle_grep.py
```

Maps the current endpoint surface without any authenticated request.
Detects endpoint additions/removals between gmgn releases.

### Step 2 — Submit F1 + F2 now

Both drafts are in `submissions/2026-07-10_finding_*.md`. Redact JWT
placeholders, fill in wallet/code specifics, paste into HackenProof.

### Step 3 — Confirm Class A on real target (highest payout)

```bash
# 1. Fill in secrets.local.json with TWO of your accounts
# 2. Refresh JWTs (they expire in 30 min)
# 3. Run

python attack_scripts/confirmation_two_account.py \
    --chain bsc --live --i-attest-both-accounts-are-mine
```

Browser-assisted flow — script pauses, you complete `postNonce + sign +
verify_wallet_signature` in gmgn.ai UI as Account A binding Wallet A,
paste the `txn_id` back. Script fires the modified `bind_wallet` with
Wallet B's address. If Wallet B ends up in Account A's `linked_bsc`,
Class A is confirmed.

### Step 4 — Confirm the other 9 probes (one at a time)

Read-only first (safest):
```bash
python attack_scripts/confirmation_full_suite.py \
    --chain bsc --live --i-attest-both-accounts-are-mine \
    --probe D_prime
python attack_scripts/confirmation_full_suite.py \
    --chain bsc --live --i-attest-both-accounts-are-mine \
    --probe D_dprime
python attack_scripts/confirmation_full_suite.py \
    --chain bsc --live --i-attest-both-accounts-are-mine \
    --probe V7
```

Then auth-bypass probes with safe params:
```bash
--probe E     # self-swap of 1 wei — fails at DEX slippage
--probe D     # approve to burn address — economically null
```

Then batch order probes (state change, auto-canceled):
```bash
--probe C_dca
--probe C_limit
--probe C_smart
```

Finally A′ (browser-assisted like A):
```bash
--probe A_prime
```

### Step 5 — Dry-run any probe before firing

```bash
python attack_scripts/confirmation_full_suite.py --dry-run --probe all
```

Prints every request body without sending. Use this to verify payloads
target only wallets from your `secrets.local.json`.

### Step 6 — Mobile confirmation (no laptop required)

Every read-only probe fits in a single HTTP request pasteable into
Postman iOS / HTTPie iOS / Insomnia mobile / Termux+curl. See the
"Mobile HTTP client workflow" section in the session log or the
individual probe helpers.

---

## Safety design — what protects the tester

1. **Attestation gate** on every live script — non-skippable typed string
   confirmation before any request fires.
2. **Per-probe consent** — script pauses before each probe, prints exactly
   what request will be sent, requires `[y/N]`.
3. **Dry-run mode** — see all payloads without sending.
4. **Config restriction** — accepts exactly two accounts, exactly two
   wallets. Third-party addresses cannot be introduced via config.
5. **Distinct-account check** — refuses to run if both tokens resolve to
   the same `user_id`.
6. **Economically neutral parameters** — 1 wei amounts, burn-address
   spenders, self-token swaps.
7. **Automatic cleanup** — every state change (bind, order create,
   approval) triggers immediate reverse operation.
8. **Evidence file per session** — timestamped JSON with full request /
   response history, gitignored.
9. **No discovery endpoints called during confirmation** — enumeration
   surfaces (`/defi/quotation/v1/rank/*`, `invite_info` on non-owned
   wallets) are used only during static recon, never during live probes.

---

## Root cause — fix pattern

Every finding is a variant of the same missing check. One handler-level
fix closes the whole surface:

```pseudo
def any_wallet_scoped_endpoint(request):
    jwt_user_id = validate_jwt(request.auth)
    chain = request.body.get("chain") or infer_from_endpoint()
    user_wallets = get_linked_wallets(jwt_user_id, chain)

    subject = request.body.get("from_address") \
           or request.body.get("wallet_address") \
           or request.body.get("address")

    if subject not in user_wallets:
        return HTTP_403 {"code": 40300100,
                        "msg": "forbidden: wallet not owned by requester"}

    # only proceed if ownership verified
    ...
```

Apply to every endpoint listed in the findings tables above.
Additional hardening (per-finding remediation guidance) is documented
in each submission draft.

---

## Related research artifacts NOT in this repo

The `probe.py` / `analyze.py` scripts surface signals for a separate
Solana memecoin trading tool (see the top-level roadmap under
"Solana Trading Signal Layer"). That work is unrelated to the
HackenProof engagement and lives on a separate branch.
