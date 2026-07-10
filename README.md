# Str8Gold — Web3 Security Research Toolkit

Str8Gold is a suite of security-research tools targeting the Web3 stack —
site audit, key leak validation, threat-graph reconstruction, plus an
authorization-focused attack suite for authenticated APIs. Every package
plugs into a shared kernel (`commonkit`) and follows the same reporting
conventions.

Active engagement documented in `research/gmgn/` (HackenProof program:
GMGN Web & Mobile Vulnerability Bounty).

---

## Toolkit — packages

| Package | Job |
|---|---|
| `sentinelscan` | Async Web3 site audit — transport, exposure, client secrets, DOM surface, DNS posture, runtime instrumentation. Emits console + JSON + HTML. |
| `keyhunter` | Validated leak detection — every candidate secret gets crypto-verified (ed25519 / secp256k1 / BIP39), then optionally confirmed against on-chain state or the provider's live API. |
| `meridian` | Multi-surface threat attribution — reconstructs the campaign graph from any IOC via DNS / CT / WHOIS / EVM chains / Solana RPC, similarity-clusters, scores by connected component. |
| `wraith` | JWT / session / request-layer bypass matrix (47 mutations) against every auth-gated endpoint discovered on a target site. |
| `deadlock` | HTTP/2 single-packet race harness + state-machine flow probes. Turbo-Intruder-canonical single-packet burst, packaged as OSS Python (no Burp dependency). |
| `greed` | HAR-driven economic-abuse fuzzer. Classifies parameters by economic role and replays each request with role-aware mutations. |
| `siphon` | GraphQL abuse framework — introspection or Clairvoyance fallback, field-level auth diff, alias flood, JSON batch, depth bomb, circular fragment, CSRF-via-GET. |
| `voucher` | Gift-card / promo-code / referral fuzzer. Space detection, predictability analysis, balance-check enumeration, PIN brute, redemption-race. |
| `phantom` | OAuth 2.0 / OIDC / SAML attack framework — redirect_uri bypass variants (15), state/PKCE probes, XSW against SAML ACS. |
| `hydra` | HTTP cache poisoning / smuggling / desync — 25-header unkeyed catalog, CL.TE + TE.CL + TE.TE, HTTP/2 downgrade, cache deception, CDN fingerprint. |
| `omen` | Smart-contract rugpull / honeypot / clone detector — EVM bytecode disassembly + 8 pattern detectors, registry match, live state probes, Solana SPL/BPF authority readout. |
| `commonkit` | Shared kernel — aiohttp session builder, SQLite WAL cache, response-signature diff, JWT surgery, wordlists, Finding/Severity/Report model. |
| `research/gmgn/` | Active HackenProof engagement — mock server, static recon, bundle grep, PoC harnesses, confirmation harnesses, submission drafts. **See `research/gmgn/README.md`.** |

---

## Active engagement — gmgn.ai (HackenProof)

**Program:** https://hackenproof.com/programs/gmgn-web-and-mobile
**Class of bugs:** Broken Access Control (OWASP A01:2021) — IDOR on
authenticated endpoints where the server accepts a wallet-identity
parameter in the request body without verifying the identity matches
the JWT-authenticated caller.

### Confirmed on live target (5)

| # | Endpoint | Class | Severity |
|---|---|---|---|
| F1 | `POST /tapi/v1/fourmeme/bind_invite` | Persistent referral hijack | High |
| F2 | `POST /xapi/v1/bsc/flap/dividend_info` (+ 3 more) | Cross-account financial info disclosure | Medium |
| F3 | `POST /tapi/v1/flap/dividend_claim` | Auth bypass, blocked at signing tier | Medium |
| F4 | `POST /xapi/v1/sol/claiming` | Unsigned raw_tx returned for non-owned wallet | Medium |
| F5 | `POST /tapi/v1/fourmeme/fee_claim` | Auth bypass, blocked at tx construction | Medium |

### Hypothesized — proven in mock, pending live confirmation (10)

| Class | Endpoint(s) | Description |
|---|---|---|
| A | `postNonce` → `verify_wallet_signature` → `bind_wallet` | MPC bind chain takeover — attacker binds non-owned wallet to their MPC |
| A′ | `unbind_wallet` | Reverse-direction — unbind non-owned wallet |
| C × 3 | `mul_wallet_same_create` (dca / limit / smart_trade) | Batch endpoint accepts wallet list without per-wallet ownership check |
| D | `/tapi/v1/router/approve_address` | Approval set on non-owned wallet |
| D′ | `/tapi/v1/router/allowance` | Read allowance state on non-owned wallet |
| D″ | `/tapi/v1/router/route_simulate_tx` | Simulate swap on non-owned wallet |
| E | `/tapi/v1/swap_native_order` | Direct swap from non-owned wallet |
| V7 | `/account/trade_token` | Server accepts empty/null wallet_address |

### Root cause (all findings)

Server-side authorization checks that the caller has a valid JWT, but
does not check that the wallet address in the request body belongs to
the JWT-authenticated user. The check is UI-only (frontend's
`WalletSelect` filters to owned wallets) and can be bypassed by any
authenticated client that constructs the request manually.

### Documentation

- **`research/gmgn/HANDOFF.md`** — start here if continuing this work
- `research/gmgn/README.md` — full research state, tooling, methodology
- `research/gmgn/submissions/` — HackenProof submission drafts
- `research/gmgn/findings/` — evidence and confirmation traces

---

## Testing methodology (all engagements)

Testing methodology follows responsible-disclosure discipline:

1. **Ownership attestation** — all confirmation testing is executed against
   accounts and wallets under the reporter's sole control. Multi-account
   confirmation harnesses (`confirmation_two_account.py`,
   `confirmation_full_suite.py`) enforce a non-skippable interactive
   attestation gate + per-probe consent gate + typed-string confirmation.
2. **Mock-first proof** — every vulnerability class is reproduced against
   a local mock server (`research/gmgn/mock_gmgn.py`) modeling both
   pre-fix ("vulnerable") and post-fix ("hardened") server behavior
   before any live-target confirmation. The mock proves the class exists
   as a design pattern; the live confirmation proves the specific target
   has the pattern.
3. **Economically neutral payloads** — where a probe touches state on the
   target, parameters are selected so no economic value moves even if the
   server executes: burn-address spenders, 1-wei amounts, same-token
   self-swaps, self-cancellable batch orders.
4. **Cleanup on state change** — every state-changing probe includes an
   auto-cleanup pass (unbind, cancel, revoke) fired immediately after
   the probe returns.
5. **No third-party enumeration in confirmations** — the live-target
   confirmation harnesses reference only wallets from the reporter's
   `secrets.local.json`. Discovery endpoints (`/defi/quotation/v1/rank/*`,
   `invite_info`, etc.) are used only for surface mapping during initial
   research and are documented but not invoked during confirmation.

---

## Security posture — repo hygiene

Files that MUST never be committed:

- `research/gmgn/secrets.local.json` — live tokens and wallet addresses
- `research/gmgn/cookies.json` — live gmgn session cookies
- `research/gmgn/token.txt` — live JWT
- `live_evidence_*.json` — full request/response captures with live tokens
- `mock_evidence.json` — mock evidence pack (regenerated locally)
- `research/gmgn/recon_output/` — raw bundle grep output

The `.gitignore` covers all of the above. `secrets.example.json` and
`cookies.example.json` are the safe shape templates — copy them to the
`.local` filenames and fill locally.

---

## Getting started

```bash
# 1. Clone
git clone <this-repo>
cd Str8Gold

# 2. Install runtime deps
pip install -r requirements.txt

# 3. Run tests
pytest -q

# 4. For active engagement work, see research/gmgn/README.md
```

---

## Contact

Responsible-disclosure findings submitted through HackenProof program
channels. Do not open public issues for security-sensitive findings —
route through the bounty platform first.
