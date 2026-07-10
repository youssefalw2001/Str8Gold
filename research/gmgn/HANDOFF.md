# HANDOFF — pick up here

**Last updated:** 2026-07-10
**Session context:** this document is the single source of truth for
where the gmgn.ai HackenProof engagement stands, what's next, and what
needs the tester's hands vs. what can be done by an AI assistant.

**If you're reading this fresh (no prior conversation context), the
"AI continuation prompt" section at the bottom is the fastest way to
bootstrap.**

---

## TL;DR — what to do right now

1. **Submit F1 and F2 to HackenProof.** Drafts are complete in
   `submissions/2026-07-10_finding_1_bind_invite_idor.md` and
   `submissions/2026-07-10_finding_2_info_disclosure.md`. Only work
   remaining is filling the `<PLACEHOLDER>` fields and redacting live
   JWTs. Both are submittable today with existing evidence — no live
   traffic needed.

2. **Refresh your gmgn JWT** before any live probe. Tokens expire in 30
   minutes. Log in to gmgn.ai, grab `Authorization: Bearer <TOKEN>` from
   any authenticated XHR in DevTools.

3. **Run the read-only mobile probes first** (D′, D″, V7) — see
   `README.md` in this directory for the exact copy-paste HTTP requests.
   These are the safest confirmations, no state change possible. Paste
   the response back into any AI continuation session.

4. **Then run E and D** with the safe-payload variants (self-swap of 1
   wei, burn-address spender + 1 wei).

5. **Then run C variants** (batch trading-bot endpoints) with immediate
   auto-cancel after each.

6. **A and A′ last** — those need browser DevTools to capture `txn_id`
   from a real bind flow. Do these when you're on a desktop.

---

## Current findings status

### CONFIRMED on live gmgn.ai target (5)

Evidence lives in `findings/2026-07-10_confirmed_findings.md` and the
raw JSON files at repo root (`gmgn_confirm_results.json`, etc.).

| # | Endpoint | Class | Submission status |
|---|---|---|---|
| F1 | `POST /tapi/v1/fourmeme/bind_invite` | Persistent referral hijack | **Draft ready → submit** |
| F2 | `POST /xapi/v1/bsc/flap/dividend_info` + 3 more | Cross-account info disclosure | **Draft ready → submit** |
| F3 | `POST /tapi/v1/flap/dividend_claim` | Auth bypass, blocked at signing | Draft pending |
| F4 | `POST /xapi/v1/sol/claiming` | Unsigned raw_tx for non-owned wallet | Draft pending |
| F5 | `POST /tapi/v1/fourmeme/fee_claim` | Auth bypass, blocked at tx construction | Draft pending |

### Mock-proven, live confirmation PENDING (10)

Each of these has a mock probe (passes both hardened + vulnerable modes)
but no evidence from the real gmgn.ai server. Do NOT submit until each
individually returns CONFIRMED on the live target.

| Class | Endpoint | How to confirm | Risk of harm |
|---|---|---|---|
| A | `postNonce`→`verify_wallet_signature`→`bind_wallet` | `confirmation_two_account.py` (browser-assisted) | None if wallets are yours |
| A′ | `unbind_wallet` | `confirmation_full_suite.py --probe A_prime` | None if wallets are yours |
| C-dca | `dca_order/mul_wallet_same_create` | `--probe C_dca` (auto-cancel) | Negligible (1 wei orders, canceled immediately) |
| C-limit | `limit_order/mul_wallet_same_create` | `--probe C_limit` (auto-cancel) | Negligible |
| C-smart | `smart_trade_v2/mul_wallet_same_create` | `--probe C_smart` (auto-cancel) | Negligible |
| D | `/tapi/v1/router/approve_address` | `--probe D` (burn addr + 1 wei) | None (approval to burn addr is null) |
| D′ | `/tapi/v1/router/allowance` | `--probe D_prime` (read-only) | None (read-only) |
| D″ | `/tapi/v1/router/route_simulate_tx` | `--probe D_dprime` (read-only) | None (read-only) |
| E | `/tapi/v1/swap_native_order` | `--probe E` (same-token self-swap, 1 wei) | None (fails at DEX slippage) |
| V7 | `/account/trade_token` (empty wallet) | `--probe V7` (caller-only, no cross-account) | None (no state change possible) |

---

## Root cause — one design flaw, ten+ affected endpoints

Every finding above is a variant of one server-side bug:

**Server validates the JWT but does not validate that the wallet-identity
parameter in the request body (`from_address`, `wallet_address`, or
`address`) belongs to the JWT-authenticated caller.**

The frontend's `WalletSelect` component correctly filters the UI picker
to owned wallets, but that check is UI-only. Any authenticated client
that constructs the request manually (via curl, Postman, DevTools, or
this repo's harnesses) bypasses the filter.

**Single-fix pattern:** every affected handler needs:
```pseudo
subject = request.body.get("from_address") \
       or request.body.get("wallet_address") \
       or request.body.get("address")

user_wallets = get_linked_wallets(jwt_user_id, chain)
if subject not in user_wallets:
    return HTTP_403 {"code": 40300100,
                     "msg": "wallet not owned by requester"}
```

---

## Immediate action queue (ordered)

**Blocked on: the tester (needs hands on device)**

- [ ] Submit F1 draft to HackenProof
- [ ] Submit F2 draft to HackenProof
- [ ] Refresh JWT + run mobile probe D′ (allowance read on Wallet B)
- [ ] Refresh JWT + run mobile probe D″ (route_simulate on Wallet B)
- [ ] Refresh JWT + run mobile probe V7 (empty wallet_address)
- [ ] Refresh JWT + run mobile probe E (self-swap on Wallet B)
- [ ] Refresh JWT + run mobile probe D (approve to burn addr)
- [ ] Refresh JWT + run mobile probe C_dca (batch DCA + cancel)
- [ ] Refresh JWT + run mobile probe C_limit (batch limit + cancel)
- [ ] Refresh JWT + run mobile probe C_smart (batch smart trade)
- [ ] On desktop with DevTools — run A′ (unbind hijack)
- [ ] On desktop with DevTools — run A (MPC takeover, biggest payout)

**Blocked on: nothing (an AI can do these while tester works other tasks)**

- [ ] Draft F3 submission from existing evidence
- [ ] Draft F4 submission from existing evidence
- [ ] Draft F5 submission from existing evidence
- [ ] For any probe that returns CONFIRMED — draft the corresponding submission

---

## How to run each live probe (mobile-friendly)

For quick reference — the mobile-pasteable HTTP requests for each live
confirmation probe are documented in `README.md` in this directory
under "Workflow — how to use this toolkit → Step 6". Any mobile HTTP
client works: Postman iOS, HTTPie iOS, Insomnia mobile, Termux+curl.

For each probe:
1. Paste the HTTP request into your client
2. Replace `<JWT_A>` with your current 30-min-lifetime token
3. Replace wallet placeholders with your two owned wallets from
   `secrets.local.json` (never third-party addresses)
4. Send — check the response against the verdict rule
5. Paste the response into your continuation session — an AI drafts the
   submission from that evidence

---

## Where each thing lives

```
Str8Gold/
├── README.md                                   Toolkit index + engagement overview
└── research/gmgn/
    ├── HANDOFF.md                              THIS FILE — start here on continuation
    ├── README.md                               Engagement doc, tool inventory, workflow
    ├── mock_gmgn.py                            16-endpoint mock server (hardened/vulnerable)
    ├── static_recon.py                         Unauth'd surface mapping
    ├── bundle_grep.py                          Client-side contract extractor
    ├── secrets.example.json                    Template — copy to secrets.local.json
    ├── secrets.local.json                      GITIGNORED — your tokens + wallets
    ├── attack_scripts/
    │   ├── mpc_takeover_poc.py                 15 mock probes (offline evidence)
    │   ├── confirmation_two_account.py         Class A live-target harness
    │   ├── confirmation_full_suite.py          9 live probes (A′/C×3/D/D′/D″/E/V7)
    │   ├── mock_evidence.json                  GITIGNORED — regenerate with mpc_takeover_poc.py
    │   └── live_evidence_*.json                GITIGNORED — live-run captures
    ├── findings/
    │   ├── 2026-07-10_confirmed_findings.md    F1-F5 evidence (in-branch)
    │   └── confirmation_test.py                Older single-account confirmation script
    ├── submissions/
    │   ├── 2026-07-09_response_integrity_referral_bind.md    Earlier F1 write-up
    │   ├── 2026-07-10_finding_1_bind_invite_idor.md          F1 draft (ready to submit)
    │   └── 2026-07-10_finding_2_info_disclosure.md           F2 draft (ready to submit)
    └── hackenproof_report_template.md           Base template used by drafts
```

---

## Design decisions — WHY things are structured this way

Understanding these lets a continuing session make consistent choices
without having to re-derive them.

### Decision 1: Mock-first, live-second

Every vulnerability class is reproduced against a local mock
(`mock_gmgn.py`) that models both pre-fix and post-fix server behavior
BEFORE any live-target confirmation. Rationale:

- Proves the request shape is right without touching production
- Prevents accidentally hitting third-party wallets during initial testing
- Produces a defensible attestation trail — "we verified the bug class
  exists as a pattern, then we verified this specific target has the
  pattern using two accounts we personally own"
- Reproduction cost against real target drops to one HTTP request per
  probe once the mock has established the correct payload shape

### Decision 2: Live-target confirmation is browser-assisted or per-probe consent

The `confirmation_two_account.py` harness for Class A uses
browser-assisted mode — the tester completes `postNonce + sign +
verify_wallet_signature` in gmgn.ai's own UI as themselves, then pastes
`txn_id` into the script. No private keys are handed to the script.

The `confirmation_full_suite.py` requires:
1. A single suite-level attestation with typed-string confirmation
2. A per-probe `[y/N]` consent gate before every request
3. `--dry-run` mode to preview all payloads before sending
4. `--probe <NAME>` filter to run one class at a time

Rationale: attestations only mean something if the person running the
script is the account owner. Attestation-by-proxy through an AI helper
does not actually attest to anything.

### Decision 3: No third-party enumeration in confirmation

Discovery endpoints like `/defi/quotation/v1/rank/bsc/swaps/24h` were
used during initial research to identify the surface (documented in the
F2 submission) but are NEVER called during confirmation runs. All live
probes reference only wallet addresses loaded from
`secrets.local.json` — which the tester attests to owning.

### Decision 4: Economically neutral payloads on state-changing probes

- Class D (approve): spender = `0x000...dEaD` burn address, amount = 1
  wei. Approval to a burn address is economically null even if server
  executes on-chain.
- Class E (swap): `token_in == token_out`, amount = 1 wei. Same-token
  self-swap fails at DEX slippage regardless of server behavior.
- Class C (batches): 1 wei amounts, 86400s (24h) interval, immediate
  auto-cancel after order creation.

Rationale: even in the worst case where the server actually signs and
broadcasts, no economic value moves. This lets the tester safely confirm
the API-tier auth bypass without risking fund loss on their own wallets.

### Decision 5: Every state change gets automatic cleanup

- Bind → Unbind
- DCA/limit/smart_trade order create → cancel
- Approval → Revoke (approve to 0)

Cleanup fires immediately after the probe response is captured. If
cleanup fails, script prints manual reversal instructions.

### Decision 6: JWT lifetime is 30 minutes, so scripts fetch fresh tokens

Tokens are ES256-signed with 30-minute expiry. Any live probe assumes
the token was fetched from a live gmgn.ai session within the last few
minutes. Sessions/scripts that pause more than ~25 minutes should
require token refresh before firing further requests.

### Decision 7: Repo hygiene is enforced by `.gitignore`, not by convention

Files that must never be committed are gitignored at the repo root:

```
research/gmgn/secrets.local.json
research/gmgn/attack_scripts/*_evidence*.json
research/gmgn/attack_scripts/live_evidence_*.json
research/gmgn/recon_output/
__pycache__/
```

`git status --ignored` should confirm these show up as `!!` (ignored)
before any push.

---

## Token / secrets management

**JWT lifetime:** 30 minutes (ES256-signed). Refresh before each live
probe session.

**How to grab a fresh JWT:**
1. Open gmgn.ai in a browser, logged in
2. F12 → Network tab → filter by XHR/fetch
3. Trigger any authenticated action (any nav in the app)
4. Right-click one of the outgoing requests → Copy → Copy as cURL
5. Extract `authorization: Bearer <TOKEN>` from the copied curl
6. Paste into `research/gmgn/secrets.local.json` under `account_a.token`

**How to grab a second account's JWT:**
Repeat in a private/incognito window logged into your second gmgn account.

**Cookie extraction:**
1. F12 → Application → Cookies → `.gmgn.ai`
2. Copy each cookie value into `secrets.local.json` under `cookies`
3. Only include cookies the endpoints actually require (`__cf_bm`,
   `_csrf`, `_did`, `_wt`, `sid` are the important ones — the `_ga_*`
   analytics cookies don't affect API auth)

---

## AI continuation prompt

If you're starting a fresh AI session and want to pick up this engagement
from wherever it stands right now, paste this as your opening message:

```
I'm continuing a HackenProof bug bounty engagement on gmgn.ai.
The repo is at github.com/youssefalw2001/Str8Gold, branch
research/gmgn-full-audit-suite. Read HANDOFF.md and README.md in
research/gmgn/ first — they contain the full state.

Current status: 5 findings confirmed on real target (F1-F5),
10 mock-proven hypotheses pending live confirmation (Classes A, A',
C×3, D, D', D'', E, V7). F1 and F2 submission drafts are complete
in research/gmgn/submissions/. Findings 3-5 need drafting from
the existing evidence.

Constraints:
- Never enumerate or touch third-party wallets in confirmations
- All live probes must use only wallets from secrets.local.json
- Mock-first: every vulnerability class must be proven against
  mock_gmgn.py before any live-target request
- Attestation-gated harnesses only, never bypass the consent gates
- Economically neutral payloads on state-changing probes

Immediate next action queue is at the top of HANDOFF.md. Ask what
I've done since the last update, then propose the next single step.
```

That prompt is enough to bootstrap any capable AI assistant into the
same context without needing conversation history. Update this doc
after every meaningful state change so the prompt stays accurate.

---

## Update discipline

**When to update this file:**

- After every live probe run (mark result in "Findings status")
- After every submission filed (move item from queue to completed)
- After every mock harness or PoC change (update file list + decisions)
- After every branch push (update timestamps)
- Never commit this file with live tokens embedded — token guidance is
  fine but actual tokens go in `secrets.local.json` (gitignored)

**One-line status update pattern for commits:**

```
docs(gmgn): HANDOFF status — <what changed>

Example:
  docs(gmgn): HANDOFF status — D' allowance IDOR confirmed live
```

That keeps the git history readable as a research journal.
