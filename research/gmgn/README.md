# research/gmgn — Solana memecoin signal research + gmgn.ai bug bounty toolkit

Reusable tooling for two related jobs against `gmgn.ai`:

1. **Launch-time signature extraction** — 170-token differential analysis identifying what separates 20-50x runners from duds at launch time. Uses gmgn's own labeled data to build a real-time entry filter.
2. **Bug bounty harness** — targeted test harness for the `/tapi/v1/fourmeme/bind_invite` IDOR hypothesis, plus mock server to validate the harness offline before running against production under HackenProof scope.

## Security note — READ FIRST

**`cookies.json` and `token.txt` MUST NEVER be committed to a public repository.**

These files contain a live gmgn session — anyone with them has your account access until the tokens expire (JWT: ~30 min, session cookies: weeks). The repo's `.gitignore` excludes `research/gmgn/cookies.json` and `research/gmgn/token.txt` by default. If you rotate them, keep them local.

`cookies.example.json` and `token.example.txt` are included as shape templates — copy to `cookies.json` / `token.txt`, fill in with your own values from browser dev tools.

Cookie extraction:
1. Log in to gmgn.ai
2. F12 → Application → Cookies → `.gmgn.ai`
3. Export or copy each cookie's value into `cookies.json`

Token extraction:
1. F12 → Network → any XHR to `/defi/quotation/v1/*`
2. Copy the full `Authorization: Bearer <TOKEN>` value
3. Paste the JWT part (three dot-separated segments) into `token.txt`

## Files

```
probe.py                        170-token signature extractor
                                Pulls top swaps + new pairs from gmgn's
                                authenticated endpoints. Classifies tokens by
                                peak market cap and diffs launch-time features
                                between runners and duds. Output: analysis.json
                                (gitignored — your local research output).

analyze.py                      Second-pass analysis of probe.py output.
                                Human-readable summary of the runner signature
                                across the 50x+ / 20-50x / 5-20x tiers.

dump_shape.py                   Endpoint discovery helper. Fetches each
                                candidate API path and prints the response
                                shape so we know how to parse. Use this when
                                gmgn's frontend changes and endpoints move.

mock_gmgn.py                    In-process mock of the fourmeme bind_invite
                                endpoint. Two modes — hardened (server checks
                                JWT ownership of from_address) and vulnerable
                                (server accepts any from_address). Zero
                                network access outside localhost.
                                Run: python mock_gmgn.py --mode vulnerable

demo_both_modes.py              End-to-end demo — spins mock_gmgn in-process,
                                runs the harness against both hardened and
                                vulnerable modes, prints verdict for each.
                                Proves the harness fires correctly before
                                any production traffic.

fourmeme_idor_test.py           The actual bug bounty harness.
                                REQUIRES HackenProof scope confirmation and
                                two accounts that YOU own before running
                                against gmgn.ai production. The harness
                                enforces a 7-attestation gate on production
                                targets; mock-mode (localhost) skips the gate.

hackenproof_report_template.md  Bug bounty submission template. Reproduction
                                skeleton, root-cause hypothesis, impact chain,
                                remediation suggestion. Ready to fill in when
                                the harness returns VULNERABLE_CONFIRMED.

cookies.example.json            Template for cookies.json — DO NOT commit real values
token.example.txt               Template for token.txt — DO NOT commit real values
```

## Quick start — signature extraction

```bash
# 1. Copy cookie template and fill with your real session
cp cookies.example.json cookies.json
# ... paste your real cookies into cookies.json

# 2. Pull the 170-token dataset and diff
pip install aiohttp brotli
python probe.py

# 3. Read the differential summary
python analyze.py
```

Output: `analysis.json` (raw dataset) + printed signature table showing which features separate runners from duds at launch time.

## Bug bounty flow

**Step 0 — Before touching production:**

```bash
# Verify the harness works against both simulated server modes
python demo_both_modes.py
```

Expected output:
- `VERDICT: VULNERABLE_CONFIRMED` in mode `vulnerable`
- `VERDICT: HARDENED_CONFIRMED` in mode `hardened`

If both verdicts print correctly, the harness is proven end-to-end.

**Step 1 — Register on HackenProof:**

https://hackenproof.com/programs/gmgn-web-and-mobile

Read the program scope. Verify that authenticated-endpoint IDOR testing against your own accounts is in-scope.

**Step 2 — Set up two test accounts:**

- Account A: primary gmgn account, valid Access JWT, one BSC wallet linked
- Account B: second gmgn account (separate email, separate BSC wallet), valid Access JWT

**Step 3 — Run the harness against production:**

```bash
python fourmeme_idor_test.py \
  --base-url https://gmgn.ai \
  --jwt-a "<Account A JWT>" \
  --jwt-b "<Account B JWT>" \
  --wallet-a "<Account A's BSC wallet>" \
  --wallet-b "<Account B's BSC wallet>" \
  --code-a "<Account A's invite code from get_tg_invitation_code>"
```

The 7-attestation gate must all be answered `yes` before any request is sent.

**Step 4 — If harness returns VULNERABLE_CONFIRMED:**

Fill in `hackenproof_report_template.md` with the actual reproduction values, submit through HackenProof. Do not publicly disclose until program's disclosure window closes.

**Step 5 — If harness returns HARDENED_CONFIRMED:**

The bug doesn't exist. Move on. Update this README with the negative result so nobody re-tests the same hypothesis.

## Related research artifacts NOT in this repo

The 170-token analysis surfaced these actionable signals for a real-time
memecoin trading tool (`bundle`, `wake`, `whisper`, `solscout`, `jup`
per the top-level README roadmap):

- Launch-time signature: renounced mint + renounced freeze + Twitter present
  + Pump.fun launchpad + top-10 holder rate ~20% + dev hold rate ~0%
- Bundler funder identified from data: `BmFdpraQhkiDQE6SnfG5omcA1VwzqfXrwtNYBwWTymy6`
  seeded 8 runners and 0 duds in the sample — track this wallet.

See the top-level `README.md` "Roadmap — Solana Trading Signal Layer" for
the follow-on tool build.
