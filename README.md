# Str8Gold

Twelve-package offensive security + Web3 audit arsenal. Purpose-built for high-payout bug classes on modern SaaS and Solana/EVM applications: cache poisoning, request smuggling, OAuth abuse, GraphQL abuse, gift-card fuzzing, HTTP/2 races, contract rugpulls, key leakage, and multi-surface threat attribution.

---

## AI operator quick-brief

**If you are an AI operating on this repo, read this section first — it is the fastest path to understanding what these tools do and how they compose.**

- **12 Python packages** live in this repo. Nine are offensive audit tools with CLI entry points, one (`commonkit`) is the shared kernel, and two (`hydra`, `omen`) were added in PR #9.
- **Everything speaks the same finding/report model** via `commonkit.report.Finding` + `commonkit.report.Report`. JSON + HTML output is uniform across every tool.
- **Everything shares one HTTP layer** via `commonkit.session.build_session()` — permissive TLS, UA rotation, tuned pooling, verify-tls opt-in for audit.
- **Every tool has `--json` and `--html` output flags**, a `--help` that documents flags, and returns exit code 1 when HIGH+ findings are present (2 for `omen` if verdict is `LIKELY_RUG`).
- **All 12 packages install as one wheel**: `pip install -e .` from repo root registers every CLI (`sentinelscan`, `keyhunter`, `meridian`, `wraith`, `deadlock`, `greed`, `siphon`, `voucher`, `phantom`, `hydra`, `omen`).
- **Test suite:** 137 tests across every module. `pytest -q` from repo root.

---

## Full arsenal at a glance

| Package | Category | Purpose | CLI |
|---|---|---|---|
| `sentinelscan` | Core Audit | Web3 site vulnerability assessment — TLS, exposure, DOM, DNS, secrets, drainer signatures, wallet-intent decoding, sourcemap analysis, runtime instrumentation, integrity baselines, threat-intel feeds | `sentinelscan` |
| `keyhunter` | Core Audit | Cryptographically-validated private-key + API-key leak detection with on-chain proof-of-life enrichment | `keyhunter` |
| `meridian` | Core Audit | Multi-surface threat attribution — reconstructs campaign graphs from any IOC across DNS, CT, WHOIS, HTTP, JS fingerprint, EVM (10 chains), Solana | `meridian` |
| `omen` | Core Audit | Smart contract rugpull / honeypot / clone detector with 10-chain EVM + Solana SPL support (PR #9) | `omen` |
| `wraith` | Attack Suite | 47-mutation JWT / session / header authorization bypass matrix | `wraith` |
| `deadlock` | Attack Suite | HTTP/2 single-packet race + state-machine flow probes | `deadlock` |
| `greed` | Attack Suite | Economic-abuse business-logic fuzzer, HAR-driven | `greed` |
| `siphon` | Attack Suite | GraphQL abuse framework — introspection, alias flood, JSON batching, depth bomb | `siphon` |
| `voucher` | Attack Suite | Gift card / promo / referral fuzzer — space detection, predictability, PIN brute, redemption race | `voucher` |
| `phantom` | Attack Suite | OAuth 2.0 / OIDC / SAML attack framework — 15 redirect_uri bypasses, PKCE, state, SAML XSW | `phantom` |
| `hydra` | Attack Suite | HTTP cache poisoning, parameter cloaking, request smuggling, cache deception, H2 downgrade smuggling (PR #9) | `hydra` |
| `commonkit` | Kernel | Shared session, cache (SQLite WAL + TTL), diff/signature, JWT util, wordlists, Finding/Report model with JSON + HTML emitters | — |

---

## Recent releases (PR history)

- **PR #6** (`feat/meridian-and-keyhunter-helius-fix`) — landed `meridian` (multi-surface attribution engine) and `keyhunter` v2 (on-chain enrichment turning "found a key" into "found a key controlling $5M, last tx 2 hours ago"). Fixed Helius API-key probe to use `getAsset` (auth-gated) instead of `getHealth` (public) after PR-5 fix was only partially applied.
- **PR #7** (`feat/attack-suite`) — landed the seven-package attack suite: `wraith`, `deadlock`, `greed`, `siphon`, `voucher`, `phantom`, and the `commonkit` shared kernel. Also included the `phantom` SPA-router false-positive fix for OAuth authorize/token discovery.
- **PR #8** (`integration/pr6-pr7`) — rollup: brought PR #6's `meridian/scoring.py` `self_infrastructure` label fix onto PR #7's attack-suite base. Merged to `main` as commit `b798f7e`.
- **PR #9** (`feat/hydra-omen`) — landed `hydra` (HTTP desync framework, six attack surfaces) and `omen` (smart contract rugpull detector, 10 chains). 68 new tests, 137/137 passing.

---

## Per-package capabilities

### `sentinelscan` — Web3 site vulnerability engine

**Detection modules:**
- Transport posture (expired/near-expiry TLS, TLS 1.0/1.1 support, missing security headers, CSP gaps, HSTS gaps, CORS misconfig)
- Exposure enumeration (`.env`, `.git/*`, keypairs, seed files, wallet files, source maps, admin endpoints)
- Client-side secret leaks (Solana keypairs, EVM keys, BIP39 mnemonics, PEM blocks, provider API keys, cloud tokens, DB strings)
- Wallet-intent decoding (`approve`, `permit`, `permit2`, `setApprovalForAll`, `transferFrom`, `signAllTransactions`, `eth_sign`, `eth_signTypedData`)
- Threat intelligence cross-reference (known drainer wallets, phishing infrastructure hosts, drainer-script URL fingerprints)
- Obfuscation detection (obfuscator.io, packer, JSFuck, jscrambler, `eval(atob(...))`) with Shannon entropy analysis
- JWT audit (alg=none, weak long-lived HS-signed, missing/absurd exp, kid injection surface)
- Dependency audit via sourcemap `sources[]` extraction + version banner parsing
- Runtime instrumentation via Playwright (headless wallet-call decoding) — optional via `--runtime`
- Integrity baseline (SHA-256 all assets, detect drift) — optional via `--baseline`
- Manifest comparison for supply-chain compromise catch
- Dispatch evasion detector (string-concat, bracket-notation, Proxy wrapping, eval, Reflect.apply)
- Encoded-secrets detector (atob + key context, hex-across-vars, XOR deob, Buffer.from hex)
- Identifier statistical analysis (custom obfuscation below Shannon threshold)

**Usage:**
```bash
sentinelscan https://target.example --json report.json --html report.html
sentinelscan -f targets.txt -c 40 --severity-min MEDIUM
sentinelscan https://target.example --runtime --enrich --baseline ./baseline.json
```

### `keyhunter` — Validated key leak detection

**Five confidence tiers:**
- `pattern` — regex match only
- `test_vector` — cryptographically valid but a known-public test key
- `crypto_valid` — ed25519 / secp256k1 / BIP39 checksum validated
- `api_confirmed` — provider 200 to a live probe with the leaked key
- `active_on_chain` — derived address has non-zero balance or tx history

**Live provider probes:** Helius (getAsset auth-gated), Alchemy, Infura, QuickNode (getBlockHeight body check), Moralis, Etherscan.

**Curve-constant allowlist** filters false positives from secp256k1, Ed25519, P-256, P-384, BN254/alt_bn128 curve constants embedded in wallet library bundles.

**Usage:**
```bash
keyhunter https://target.example --json report.json
keyhunter -f targets.txt --wayback --probe-apikeys --json full.json
```

### `meridian` — Multi-surface threat attribution

**Surfaces expanded in parallel:**
- DNS (A/AAAA/NS/MX/TXT + reverse-DNS via `dnspython`)
- Certificate Transparency (crt.sh SANs per issued cert)
- WHOIS (registrant node as pivot for sibling clustering)
- HTTP live page + all `<script src>` assets + inline scripts
- JS structural fingerprint (normalized hash collapses obfuscated variants)
- EVM (Etherscan v2 across 10 chains — ETH, BSC, Polygon, Arbitrum, Optimism, Base, Avalanche, Fantom, Linea, Scroll)
- Solana JSON-RPC (program-vs-wallet, funding signer, sigs)
- Post-expansion similarity clustering — SIMILAR_TO edges between wallets sharing a funder, contracts sharing a deployer, bundles in the same normalized-size neighborhood
- Connected-component partition + campaign scoring with `self_infrastructure` / `drainer_operator` / `onchain_cluster` / `phishing_cluster` / `infra_reuse` labels

**Emitters:** JSON, interactive HTML (vis-network, no build step), Neo4j Cypher import script, Mermaid diagram.

**Usage:**
```bash
meridian --seed drainer-example.com --json out.json --html out.html
meridian --seed 0xdead... --chain ethereum --neo4j import.cypher
```

### `omen` — Smart contract rugpull / honeypot / clone detector (PR #9)

**Detection layers:**
- Static bytecode analysis — EVM opcode disassembler, function-selector extraction, PUSH20/PUSH32 immediate collection, control-flow histogram
- 8 pattern detectors: hidden mint, transfer blocklist, pause switch, selling-disable surface (hardcoded DEX router + heavy CALLER opcodes), upgradeable proxy (EIP-1967 slots + DELEGATECALL), emergency drain, SELFDESTRUCT, tax setters
- Registry match — SHA-256 fingerprint of sorted selector list (order-independent), user-supplied JSON registry with must-have / must-not-have heuristics
- Live state probes via read-only `eth_call` — ownership renounced check, paused state, name/symbol/decimals/totalSupply, transfer dry-run from burn address to catch suspicious revert reasons
- Solana track — SPL mint-authority + freeze-authority readout + BPF upgrade-authority state

**Composite verdict:** LIKELY_RUG / SUSPICIOUS / REVIEW_REQUIRED / CAUTION / CLEAN

**Chains:** ethereum, bsc, polygon, arbitrum, optimism, base, avalanche, fantom, linea, scroll, solana

**Usage:**
```bash
omen --address 0x... --chain ethereum
omen --address 0x... --chain bsc --registry ~/rugs.json --json out.json
omen --address <base58> --chain solana
```

### `wraith` — Auth token bypass matrix (47 mutations)

**Mutation modules:**
- JWT header: alg:none (4 case variants), RS/ES→HS confusion, kid injection (SQLi + traversal + SSRF + cmd), jku/x5u swap, embedded jwk
- JWT claims: exp bump/removal, nbf=0, iss/aud/sub forgery, role injection across every common claim name
- JWT signature: empty, missing segment, truncated, HS256 dictionary brute + re-sign, non-HS→HS256 downgrade
- Session: Shannon entropy, chi-squared uniformity, sequential-ID (base-16 + base-36), cookie flag audit, refresh rotation
- Headers: IP spoof across 15 header names × 3 IPs, X-Original-URL/X-Rewrite-URL/X-Override-URL ACL bypass, verb tampering, X-HTTP-Method-Override, Authorization case sensitivity, bearer-in-query

**Detection:** 3-anchor baseline diff (unauth / auth_valid / auth_invalid) with response-signature denoising — eliminates the "any 2xx = success" false positives.

**Usage:**
```bash
wraith --url https://target.example --token eyJ... --json out.json
```

### `deadlock` — HTTP/2 single-packet race + state-machine framework

**Two attack primitives:**
- Single-packet HTTP/2 burst — Turbo-Intruder-style, opens TLS+H2, prepares N stream frames with body[:-1] in one `socket.send()`, sends all last-bytes in the second `socket.send()` with END_STREAM. Forces coupon redemption / gift-card double-claim / referral farming races within microseconds.
- State-machine flow probes — given an ordered JSON flow spec, enumerates SKIP / REORDER / REWIND / DUPLICATE variants. Flags any variant where an unreachable step returns 2xx.

**Detector:** IDEMPOTENT / VULNERABLE_DUPLICATE / SILENT_MULTIPLE / NOISY classification via success/failure keyword scoring plus status histogram + body-hash unique count.

**Usage:**
```bash
deadlock race --url https://target.example/redeem --concurrency 20
deadlock flow --spec flow.json
```

### `greed` — Economic-abuse business-logic fuzzer

Input: HAR export of an authenticated flow.

**Parameter classification (10 economic roles):**
- amount, discount, quantity, price, currency, user_id, object_id, role, email, url

**Role-specific payload sets:**
- amount: 15 mutations (zero, negative, sub-cent, int64 overflow, scientific, NaN, Infinity)
- discount: 7 (101%, 200%, 999%, negative)
- id: increment/decrement BOLA + admin IDs (1, 0, admin)
- role: 'admin', 'superuser', 'root', ['admin'], true, {admin:true}
- url: attacker.example, protocol-relative, javascript:, confusion suffix

**Usage:**
```bash
greed --har flow.har --json findings.json
```

### `siphon` — GraphQL abuse framework

**Attacks:**
- Full `__schema` introspection with Clairvoyance-style enum fallback via "Did you mean X?" error parsing (works even when introspection is "disabled")
- Field-level auth diff (mutations sent WITHOUT auth header; if data returns, that field skipped auth)
- Alias flood (`{ a1: redeem(code:X) a2: redeem(code:X) ... a100: redeem(code:X) }` — 100 executions in one request)
- JSON array batching
- Depth bomb (20-level nested)
- Circular fragment
- CSRF via GET

**Economic-abuse ranking** — mutations ranked by name similarity to 20+ economic keywords (redeem, apply, claim, refund, upgrade, mint, airdrop, transfer, giftCard, referral, makeAdmin, elevate).

**Usage:**
```bash
siphon --url https://target.example/graphql --json out.json
```

### `voucher` — Gift card / promo / referral fuzzer

**Five audits:**
1. Space detection — infers charset, length range, delimiter, group template, Luhn checksum, total combinations
2. Predictability analysis — sequential, timestamp-derived, prefix/suffix fingerprint, Shannon entropy, chi-squared uniformity
3. Balance-check enumeration — rate-limit-aware brute
4. PIN brute-force — with lockout detection (429/423/403 + body text scan)
5. Redemption race — uses `deadlock`'s HTTP/2 racer for double-redemption probing

**Usage:**
```bash
voucher --url https://target.example/redeem --sample-codes A1B2,C3D4,E5F6 --json out.json
```

### `phantom` — OAuth 2.0 / OIDC / SAML attack framework

**OAuth 2.0 / OIDC:**
- 15 redirect_uri validation bypasses (suffix confusion, userinfo fragment, path traversal, open-redirect chain, scheme downgrade, non-http schemes, protocol-relative, Unicode homograph, URL-encoded slash, port confusion, null-byte, fragment target trick)
- State probes (missing, empty, trivial)
- PKCE downgrade to `plain`, PKCE omitted
- Token endpoint code-for-token without client auth
- Discovery hygiene (missing S256, implicit flow advertised, missing jwks_uri)
- SPA-router false-positive guard on authorize/token discovery (PR #7 fix)

**SAML:**
- 8 XSW variants against the ACS endpoint
- Fully unsigned SAML response probe

**Usage:**
```bash
phantom --url https://sso.target.example --json out.json --html out.html
```

### `hydra` — HTTP cache poisoning / smuggling / desync (PR #9)

**Six attack surfaces:**
1. Unkeyed header cache poisoning (25-header canonical catalog, 3-phase detection with cache-buster, clean-refetch confirmation)
2. Parameter cloaking / HPP (10 variants — duplicate at start/end, array notation, null-byte, semicolon, tab, newline, comma-list, case toggle, key null-byte)
3. Request smuggling (CL.TE, TE.CL, TE.TE with obfuscated values, tab-prefixed TE) — raw-socket timing side-channel
4. HTTP/2 → HTTP/1.1 downgrade smuggling (CRLF, bare-LF, bare-CR injection into `:path` pseudo-header)
5. Web cache deception (20+ candidate paths × 12+ static suffixes × 7 path tricks)
6. Cacheable endpoint discovery (CDN fingerprint — Cloudflare, Fastly, Akamai, CloudFront, Varnish, Vercel, Netlify, Sucuri)

**Non-destructive by design** — every probe URL carries a `?_cb=<random>` cache-buster.

**Usage:**
```bash
hydra --url https://target.example --json report.json
hydra --url https://target.example --skip-smuggle --skip-downgrade
```

### `commonkit` — Shared kernel

- `session.py` — aiohttp session builder, UA rotation, tuned pooling, permissive-TLS mode
- `cache.py` — SQLite WAL cache with TTL
- `diff.py` — response signature + diff analyzer with CSRF/timestamp/request-ID/hex-hash denoising
- `jwt_util.py` — surgical JWT decode/encode/sign, HS256 dictionary brute (no third-party dep)
- `wordlists.py` — JWT weak secrets, admin paths, IP-spoof headers, HTTP verbs
- `report.py` — Finding / Severity / Report model with JSON + self-contained HTML emitter

---

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Optional: headless runtime instrumentation for sentinelscan
pip install -e ".[runtime]"
playwright install chromium
```

Python 3.11+ required.

## Run everything

```bash
pytest -q                    # 137 tests, all packages
sentinelscan --help          # any of the 11 CLIs
hydra --url https://target.example --skip-smuggle
omen --address 0x... --chain ethereum
```

## Bug-class payoff ranges (documented HackerOne/Bugcrowd data)

| Bug class | Tool | Range |
|---|---|---|
| OAuth `redirect_uri` bypass | `phantom` | $5k–$40k |
| BOLA / IDOR via param mutation | `greed` | $2k–$25k |
| GraphQL introspection + alias flood | `siphon` | $3k–$15k |
| HTTP/2 single-packet race | `deadlock` | $10k–$100k |
| JWT alg confusion | `wraith` | $5k–$30k |
| Cache poisoning | `hydra` | $5k–$50k |
| Request smuggling / H2 desync | `hydra` | $10k–$100k |
| Cache deception | `hydra` | $2k–$25k |
| Solana private key leak with $-value | `keyhunter` | Depends on wallet balance |
| Smart contract rugpull detection | `omen` | Loss prevention |

---

## Roadmap — Solana Trading Signal Layer (planned)

Follow-up package suite to turn the arsenal from "audit tools" into "audit tools + memecoin-signal bot." Everything below reuses `meridian`, `keyhunter`, `omen`, and `commonkit` as analytical primitives — this is signal aggregation, not new detection.

### `bundle` — Bundle & sniper detection (build first)
Given a new token launch, detects if buyers in the first N blocks were coordinated (same funding source, same block, wallet age <7 days). Reuses `meridian` clustering. Bundle-clean is a hard prerequisite for any buy signal. Estimate ~600 lines.

### `wake` — Whale / smart-money wallet tracker
WebSocket subscription (`logsSubscribe` on Jupiter router + Raydium/Pump.fun program IDs) to a curated wallet list of known-profitable Solana traders. Alert when N of them buy the same new token within a time window. Enrich via `omen` + `bundle` before firing. Estimate ~800 lines.

### `whisper` — Social signal aggregator
Three ingestion pipelines feeding one correlation layer:
- **X/Twitter track** (X API v2 filtered stream, ~$100/mo) — tracks KOL accounts + token ticker mentions, cross-references KOL known wallets to detect "buy-before-tweet" front-running (real insider signal)
- **Telegram track** (Telethon MTProto client) — monitors curated alpha groups, dev announcement channels, sniper coordination groups
- **Discord track** (bot mode for clean, user-token mode for coverage — grey ToS)

Killer feature: cross-source correlation. Token that appears in TG alpha + KOL tweet + Discord dev announcement + smart-money buys + bundle-clean within a 5-minute window = high-consensus signal (~94/100). Estimate ~2000 lines full, ~700 lines X-track-only.

### `solscout` — New token discovery + scoring engine
Real-time listener on Raydium pool creation, Pump.fun bonding curve mints, letsBONK/Moonshot/Believe launches. Runs the full analysis pipeline (`bundle` + `omen` + `wake` + `whisper`) within 60 seconds of launch. Emits ranked JSON feed with composite score. Estimate ~1000 lines.

### `jup` — Jupiter swap execution wrapper (build last, if at all)
Auto-buy execution via Jupiter API with priority-fee optimization, slippage management, MEV protection via Jito bundles. **Intentionally deferred** until signal quality is validated manually over 2–4 weeks — auto-trading loses money faster than manual if calibration is off. Estimate ~1200 lines.

### Realistic expectations (documented honestly in previous sessions)
- Best-case 6mo outcome with $1k + full signal stack (top 5%): $50k–$200k
- Optimistic realistic (top 20%): $10k–$30k
- Median outcome: $2k–$5k
- Signal fusion increases win rate from ~15% (on-chain only) to ~25–35% (on-chain + social)
- Infrastructure floor: Helius Pro ~$99/mo + X API ~$100/mo + priority fees ~$50–150/mo

---

## Authorization

Every tool in this arsenal is intended for use against systems you own or have written authorization to test. Unauthorized scanning of third-party systems is out of scope.

## License

Choose a license before publishing.
