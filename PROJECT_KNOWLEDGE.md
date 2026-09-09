# Project Knowledge Base

A single reference for everything in the system: the four codebases, the tools,
the meme-coin scanning strategy, the honest track record, the API inventory, the
open blockers, and the unbuilt roadmap.

> **Secrets policy:** no API keys, bearer tokens, or private keys are stored in
> this document or committed to any repo. All credentials live in local `.env`
> files. `PRIVATE_KEY` is intentionally empty — the system is research and
> decision-support only; it never signs or submits transactions.

---

## 1. System overview

Four codebases work together:

| Codebase | Language | Role | State |
|----------|----------|------|-------|
| **Str8Gold** (`youssefalw2001/Str8Gold`) | Python | Security audit toolkit — 11 tools + shared `commonkit` | On GitHub (private), v2.3.0 |
| **solana-meme-trader** | Node.js (ESM) | Meme-coin discovery + scoring scanner (~19.7K LOC, 61 files) | Local, branch `meme-intelligence-v1`, not pushed |
| **striker** | Python | Async paper-trading engine (lives at `Str8Gold/striker/`) | Local only |
| **correct-score-lab** | Python | Dixon-Coles football correct-score betting model + parlay engine | Local, not pushed |

The Node scanner calls the Python security tools through a bridge
(`str8gold-bridge.js`), so Str8Gold's `omen` / `keyhunter` / `meridian` feed the
meme-coin pipeline's security gates.

---

## 2. Str8Gold — security audit toolkit

Application + Web3 security audit toolkit. Built for **authorized** red-team
engagements, bug bounty, and internal audits. Python 3.11+, install with
`pip install -e .`.

Architecture: each tool has `cli.py` (argparse) → attack/collection modules →
orchestrator → findings via `commonkit.report.Finding`. Tools depend on
`commonkit`, never on each other.

| Tool | Purpose | Entry point |
|------|---------|-------------|
| **sentinelscan** | Surface-level web scanner (DNS, TLS, secrets, DOM, JS analysis) | `python -m sentinelscan` |
| **keyhunter** | Client-side secret harvester — live bundles + Wayback snapshots | `python -m keyhunter` |
| **meridian** | Threat attribution — expand any IoC into a campaign graph | `python -m meridian` |
| **wraith** | Auth-bypass matrix — 47 JWT/session/header attacks per endpoint | `python -m wraith` |
| **deadlock** | HTTP/2 single-packet race condition + state-machine prober | `python -m deadlock` |
| **hydra** | Cache poisoning, request smuggling, HTTP desync | `python -m hydra` |
| **greed** | Economic-abuse business-logic fuzzer (HAR replay, role-aware) | `python -m greed` |
| **siphon** | GraphQL abuse (alias flood, batching, depth-bomb, field-auth diff) | `python -m siphon` |
| **voucher** | Gift card / promo / referral system fuzzer | `python -m voucher` |
| **phantom** | OAuth 2.0 / OIDC / SAML attack framework | `python -m phantom` |
| **omen** | Smart-contract rugpull / honeypot detector (EVM + Solana) | `python -m omen` |

**Shared `commonkit/`:** `report.py` (Finding model, JSON+HTML export),
`jwt_util.py` (manual JWT encode/decode/sign), `session.py` (aiohttp session
builder, pooling + optional UA rotation).

**Key dependencies:** aiohttp, aiodns, beautifulsoup4, lxml, cryptography,
dnspython, rich, tldextract, pynacl, coincurve, mnemonic, base58, pycryptodome,
bip-utils, python-whois, h2. Optional: playwright (runtime), pytest (dev).

**Competitive edge (bug bounty):** 11-tool automated pipeline vs. Burp-only
hunters; DeFi wallet-specific detection (`eth_sign`, `setApprovalForAll`,
`permit`); source-map exploitation with VLQ decoding + secret attribution;
KeyHunter cryptographic key validation (eliminates false positives); Omen audits
contracts AND frontend; 4 domains in ~3 minutes.

**Gaps to close:** no active exploitation (finds configs, doesn't chain to
working exploits); no authenticated testing (misses IDOR/privesc/business
logic); no dynamic fuzzing (SSRF/path traversal); no Playwright PoC builder; no
SSRF/deserialization; no SSTI/markdown-injection (the class that paid $50K on
Sky via gray-matter). Build priority: Playwright PoC → SSRF → Nuclei → template
injection → Next.js server-action fuzzer → authenticated wraith.

---

## 3. solana-meme-trader — Node.js scanner

~19,754 lines, 61 files, branch `meme-intelligence-v1`. Key files:

- `src/strategy/str8gold.js` (~1,121 lines) — main scanner: 14 hard gates, 6
  subscores, triple security, regime thresholds.
- `src/strategy/str8gold-loop.js` — continuous loop every 15 min.
- `src/strategy/xaa-stream.js` — X Activity API real-time influencer stream (10
  influencers, <30s alert).
- `src/strategy/PLAYBOOK.js` (413 lines) — all learnings as exportable constants.
- `src/services/str8gold-bridge.js` — Node→Python bridge (omen/keyhunter/meridian).
- `src/services/coingecko.js` — ESM, auto-routes `CG-` keys to pro-api.
- `src/scanner/liveScanner.js` — PumpPortal firehose 5-stage pipeline.
- `data/ledger.jsonl` — append-only Telegram alert record.

Docs in repo: `00-CODEBASE-AUDIT.md`, `01-ARCHITECTURE.md`,
`MEME_COIN_INTELLIGENCE_MANUAL_v1.md` (17 chapters), `PATTERN_FINDINGS.md`.

---

## 4. striker — Python paper-trading engine

Lives at `Str8Gold/striker/`. Architecture: PumpPortal WS → Security Gate →
Scorer → Paper Trader → Telegram Alert. Async with semaphore concurrency
(default 20). Paper mode only.

- **Security Gate** (hard-reject, any fail = reject): mint auth None, freeze auth
  None, GoPlus critical risks, ≤50% top-10 concentration, Jupiter sell sim
  succeeds with <30% impact. Sell-sim bug fixed (was 0.1% supply, broke on BONK
  93T; now `min(0.001% supply, 1000 tokens)`).
- **Scorer** (7 weighted components): security 20%, liquidity 20%, market
  quality 15%, holder distribution 15%, momentum 15%, volume quality 10%, buyer
  quality 5%. `buyer_quality` is a **placeholder at 50** — needs the wallet
  intelligence engine.
- **Config:** 0.5 SOL/position, max 10 open, min score 60, TP 2x/3x, SL −40%,
  max hold 6h. SQLite ledger at `data/paper_trades.db`.
- **States:** DISCOVERED→SCREENING→REJECTED/ANALYZING→WATCHING/ENTRY_SIGNAL→
  POSITION_OPEN→EXITING→CLOSED.

---

## 5. correct-score-lab — football betting model

Dixon-Coles goals model + market de-vigging + parlay engine.

- `csl/model/dixon_coles.py` — fit via L-BFGS-B, time decay, per-team
  sample-size ridge, min 5 appearances.
- `csl/model/scoreline.py` — ScoreGrid with Dixon-Coles tau correction.
- `csl/model/market.py` — power devig (10x lower error than proportional),
  per-book devig then average, geometric blend (default `market_weight=0.65`).
- `csl/strategy/selection.py` + `parlay.py` — Kelly staking, Monte Carlo sim.
- **Decisions:** 2–3 leg combos only (5-leg is structurally unprofitable —
  0.22% hit rate, needs 112K units to break even). Model ~7% over-confident
  (calibration 0.934). Providers: football-data.co.uk (free backbone), ClubElo,
  ESPN, Understat, OpenMeteo + paid TheOddsAPI/BetsAPI/Sportmonks.

**Tennis extension (spec'd, not built):** Barnett-Clarke Markov chain from serve
probabilities, Sackmann surface-adjusted Elo. Needs TRUE per-pick win prob >80%
to be +EV. 6-leg × 3 scores = 729 parlays. Rule: max 3 matches per tournament
per slate (correlation kill-risk).

---

## 6. Meme-coin scanning pipeline

**Discovery** (DEX Screener 15 queries + PumpPortal firehose) → **14 hard gates**
→ **6 subscores** → Opportunity/Risk composites → Telegram alerts.

**14 gates:** IDENTITY_MISMATCH, NO_SELL_ROUTE, SELL_IMPACT, AUTHORITY_MINT,
AUTHORITY_FREEZE, AUTHORITY_HONEYPOT, RUGCHECK, OMEN_LIKELY_RUG, OMEN_CRITICAL,
NO_MOMENTUM, DISTRIBUTION_INTO_RALLY, BOT_LIKE, LIQUIDITY_TOO_LOW, LMC bounds,
ABOVE_CAP_CEILING ($5M).

**Subscore weights:** Demand 30%, Momentum 25%, Security 20%, Liquidity 15%,
Social 10%.

**Triple security:** RugCheck + GoPlus + Omen.

**Config:** MC $30K–$5M, age 3–50d, minBuyers 15, minChange24h 0%, sellImpact
<8%, RugCheck <1000.

**Regime-adjusted thresholds:** CAPITULATION +12, CONTRACTION +6, EXPANSION −3
to opportunity requirement. Buy/sell ratio health 45–68%; >85% penalized. Buyer
density capped at 500 (above = bots). Social silence scores 85 (crowd not
arrived yet).

---

## 7. Strategy — 7 lessons from real losses

Each is now a hard gate in code:

1. **CONTRACT-FIRST** — verify mint identity always (confused MANIFEST with
   MELANIA once; wrong mint burned the record).
2. **MOMENTUM MANDATORY** — a dead 688-day token once scored 100/100.
3. **PRICE MUST RESPOND TO BUYERS** — BRICK had 29K buyers +3% (bots) vs. a real
   token with 637 buyers +324%.
4. **WHALE-FOLLOWING FAILS ABOVE $5M** — CATE −49% at entry above cap.
5. **ACT ON EXIT SIGNALS** — TOKABU: distribution detected, shipped anyway, −41%.
6. **EXITABILITY** — always simulate the round-trip sell.
7. **BEARER TOKENS OPAQUE** — never `decodeURIComponent` a token (destroys valid
   `%2B`/`%3D`).

**Strategy evolution:** v1 (no gates) → v2 (14 gates from 7 losses) → v3 (Omen
triple security: +5 CLEAN bonus, −25 LIKELY_RUG penalty) → v4 / v2.4 (Solana
Omen upgraded: Token-2022 extensions, holder concentration, authority wallet age,
metadata URI validation).

---

## 8. Track record (verified, honest)

> **Rule: never fabricate performance numbers.** Prior claims of "100% win rate"
> and "MANIFEST +757%" were wrong/fabricated (wrong contract) and were caught.
> Always verify contract identity before reporting.

11 verified tokens (late Aug 2026):

| Token | Entry | Result | % | Verdict |
|-------|-------|--------|---|---------|
| ZTH | $2.17M | $4.8M | +121% | BIG WIN |
| CATE | $22.3M | $39.1M | +76% | BIG WIN (was −49% @2wk, recovered @4wk) |
| MANIFEST | $9.0M | $15.2M | +69% | BIG WIN (was −18% @2wk, recovered @4wk) |
| CHONKETHA | $5.0M | $5.9M | +19% | WIN |
| TOES | $6.5M | $6.7M | +2% | FLAT |
| Webcade | $2.45M | $2.37M | −3% | FLAT (score 91) |
| DOPAMEME | $4.18M | $3.52M | −16% | LOSS (score 68) |
| TOKABU | $2.44M | $2.0M | −18% | LOSS (distribution warned) |
| GTA | $443K | $261K | −41% | DEAD (score 88) |
| PINK | $2.71M | $355K | −87% | DEAD |
| (small) | $59K | $4K | −93% | DEAD |

**Overall: 4W / 2F / 5L, win rate 36%, avg return +3%.** Unverifiable (mints not
stored): NEEGY, DROOLING, FAPCOIN, WHITEWHALE, MMGA. **Key lesson:** MANIFEST and
CATE flipped from reported losses to biggest wins by 4+ weeks — holding is the
skill. No proven statistical edge yet.

---

## 9. API inventory (as of Aug 2026)

**Working:** Helius (free, slots + DAS 100K/mo), Birdeye, Jupiter (no key, sell
sim), GoPlus (30/min, 12+ risk flags), PumpPortal WS (no key), Telegram bot,
DEXScreener (60/min), CoinGecko Pro (~$129/mo, auto-routes to pro-api), RugCheck
(20/day), GeckoTerminal (keyless, trending+new pools), Vybe Network (free 25K
credits/mo; wallet PnL needs paid ~$49/mo), Cielo Finance (free feed; tracked
wallets need Builder ~$29/mo).

**Dead/expiring:** Twitter/X bearer tokens — 3 died in the project (pattern, not
luck). Need fallback social signal or auto-rotation.

**Missing:** Bubblemaps, Hello Moon, Reddit (Apify replaces), GMGN (no wired API,
biggest data gap — Playwright blocked by Cloudflare), Solana Tracker.

**Free/no-key (football):** football-data.co.uk, Club Elo, ESPN JSON, OpenLigaDB,
Understat, Open-Meteo.

> All keys are stored in `.env`, never committed.

---

## 10. Pump.fun facts (first-party verified)

- Program ID `6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P`.
- Graduation = `real_token_reserves == 0`, NOT a USD threshold. Exactly 85.0054
  SOL deposited. MC at graduation = 410.88 SOL (floats with SOL price; "$69K"
  assumes SOL=$167.93).
- Migration goes to **PumpSwap**, not Raydium (old withdraw path disabled).
- 79.31% of supply purchasable, 20.69% reserved for pool.
- Creator field is NOT a signer — can be spoofed. `migrate` is permissionless +
  idempotent.
- Graduation rate contested (0.198%–6.7%); use 0.2–1.5% baseline. ~21K
  launches/day; 95.45% die within 90 days (CoinGecko study, 18.67M tokens).

---

## 11. Blockers and next steps

**Blockers:** (1) X bearer tokens keep dying. (2) Scanner only runs while a
session is open — needs 24/7 deploy (Railway/DO + pm2). (3) GMGN has no wired
API. (4) Scorer `buyer_quality` placeholder 50. (5) No exit-monitoring loop
calls `check_exits()`. (6) No open-position price updates. (7) PumpPortal WS
subscribe format untested live. (8) `pyproject.toml` doesn't include striker.
(9) Python deps wiped on sandbox resets (`pip install -e .` each time). (10)
Vybe PnL needs paid tier. (11) Cielo tracked-wallets needs Builder. (12) Helius
free tier 1000 sigs newest-first blocks early-buyer tracking. (13) correct-score-
lab not pushed. (14) 6 early tokens unverifiable. (15) Model 7% over-confident,
no correction applied.

**Next steps (priority order):** deploy scanner 24/7 → build wallet intelligence
engine → build exit-monitoring loop → push repos → get GMGN access → creator
reputation engine → Telegram command handler → GeckoTerminal trending pools →
momentum decay detection → CLV tracking.

---

## 12. Unbuilt roadmap

1. Wallet intelligence engine (classify sniper/smart/whale/retail) — biggest gap.
2. Creator reputation engine (persistent deployer profiles: launch/migration/rug
   rates).
3. Holder clustering (Bubblemaps + funding graph → insider detection).
4. Social intelligence (Twitter velocity + Apify Reddit/Telegram + bot detection
   + social lag).
5. Narrative classification (NLP on token names, rotation + saturation).
6. Market regime detector (SOL price + graduation rate + volume).
7. Historical similarity engine (cosine similarity on feature vectors).
8. Whale anticipation score.
9. Smart-wallet consensus (require 2+ unrelated quality wallets).
10. Telegram commands (/status /positions /stats /pause /resume /close /score).
11. Momentum decay detection (flag daily gain drop >80% from peak).
12–16. correct-score-lab: confirmed-lineups module, shot-level xG simulator, CLV
    tracker, scorecast extension, multi-book CS arbitrage scanner.

---

## 13. Ethical boundaries (hard rules)

1. No pump-and-dump token launchers — creator always has an unfair advantage.
2. No use of personal Discord session tokens — build a proper bot instead.
3. No scraping GMGN proprietary data by bypassing Cloudflare.
4. `PRIVATE_KEY` stays empty — research and decision-support only; never signs or
   submits transactions.
5. Never fabricate performance numbers — always verify contract identity.
6. Security tools are for **authorized testing only** — systems you own or have
   explicit written permission to test.
7. No secrets in source or committed docs — keys live in `.env`.

---

*Business/money-path note: the fastest revenue with the Str8Gold toolkit is
direct paid security audits for small crypto projects (client pays upfront),
not bug bounties (~20% acceptance, config-level findings often excluded).
Tiers: Quick Scan $150–300, Standard Audit $500–1000, Deep Assessment
$2000–5000.*
