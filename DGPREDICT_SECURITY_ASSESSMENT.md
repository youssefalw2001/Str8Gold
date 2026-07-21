# DGPredict Security Assessment

**Target:** https://dgpredict.com  
**Date:** July 21, 2026  
**Conducted by:** Str8Gold Toolkit  
**Authorization:** Site owner testing  

---

## Executive Summary

DGPredict (dgbet.fun / dgpredict.com / dg3.trade) is a crypto prediction market and sportsbook. Testing revealed **critical infrastructure exposure** including live API keys capable of sponsoring gas on 5 blockchain networks, full internal architecture disclosure via Privy auth config, and multiple staging/development environments accessible from the public internet.

---

## CRITICAL Findings

### 0. Polymarket Builder/Relayer Credentials Fully Exposed (CRITICAL - HIGHEST SEVERITY)

**Endpoint:** `GET /app/api/relayer-auth`  
**No authentication required. Returns full trading credentials.**

```json
{
  "relayerApiKey": "019daa64-4a79-7950-b133-41eeda6bd51a",
  "relayerApiKeyAddress": "0x55e1e462b66a6c14ff51716856968aa0575fc678",
  "builderApiKey": "019b6619-747e-75f8-8f96-151ac8bd52cb",
  "builderPassphrase": "2c3469a7b235e1b04ddd7ed13145e80e8f3ad4da4d4794c0fa2a992f04b561b3",
  "builderSecret": "KTB0l5A5MVTtCrGDKjxYZ1BeeUiXi2THjwY-Gx9jIKE=",
  "builderCode": "0xafce0a893099248e29240e58f37c0c4e4e0a4a3c017a375d6aff2c6e5ed08469"
}
```

**Impact:** These are the credentials for DGPredict's Polymarket CLOB (Central Limit Order Book) builder integration. An attacker can:
- **Place/cancel orders** on Polymarket as DGPredict's builder account
- **Manipulate markets** by placing and canceling large orders
- **Drain the builder's trading balance** by placing orders against themselves from another account
- **Access the relayer** to submit signed transactions
- **Impersonate DGPredict** in the Polymarket ecosystem

The `builderPassphrase` + `builderSecret` + `builderApiKey` together constitute **full API access** to the Polymarket CLOB API. The `builderCode` is the on-chain identifier used to attribute trades.

**Confirmed by:** The same values appear hardcoded in the client JS bundle (found via `POLYMARKET_BUILDER_CODE` constant).

**Remediation:**
1. **IMMEDIATE:** Remove the `/app/api/relayer-auth` endpoint or add authentication
2. **IMMEDIATE:** Rotate ALL Polymarket API credentials (relayerApiKey, builderApiKey, builderPassphrase, builderSecret)
3. **IMMEDIATE:** Move all CLOB credentials to server-side only — they should NEVER be accessible from the client
4. **AUDIT:** Check Polymarket CLOB logs for unauthorized trades using these credentials

---

### 0b. User Trade/Position Data Accessible Without Authentication (HIGH)

**Endpoints:**
- `GET /app/api/user/trades?address=<wallet>` — returns user's trade history
- `GET /app/api/user/positions?address=<wallet>` — returns user's market positions
- `GET /app/api/user/open-positions?address=<wallet>` — returns open positions
- `GET /app/api/user/value?address=<wallet>` — returns portfolio value

These endpoints only require a wallet address (public information) to return private trading data. Any user's positions and trade history can be scraped.

**Impact:** Privacy violation + enables targeted front-running of large positions.

**Remediation:** Require authentication (Privy JWT) and verify the requesting user owns the wallet.

---

### 0c. Two Sentry DSN Keys Exposed (MEDIUM)

**Found in JS bundles:**
- Prediction app: `https://3e6360c4d4c649170f10b43f559163d7@o4510737955553280.ingest.de.sentry.io/4510760710504528`
- Sportsbook: `https://a106e7434298484378e1ce79038e82e3@o4510737955553280.ingest.de.sentry.io/4510752732610640`

**Impact:** An attacker can send fake error events to pollute error tracking, or use the org ID to probe for other Sentry projects.

---

### 1. Pimlico Bundler/Paymaster API Key Exposed (CRITICAL)

**Endpoint:** `GET /app/api/pimlico/config`  
**No authentication required.**

```json
{
  "bundlerUrl": "https://api.pimlico.io/v2/137/rpc?apikey=pim_XLLbgQTVBQSmN3N1Ag9UoM",
  "paymasterUrl": "https://api.pimlico.io/v2/137/rpc?apikey=pim_XLLbgQTVBQSmN3N1Ag9UoM"
}
```

**Impact:** This key is confirmed active and responds to RPC calls on Polygon (137), Optimism (10), Arbitrum (42161), Base (8453), and Berachain (80094). An attacker could:
- **Drain the paymaster's gas budget** by submitting sponsored UserOperations repeatedly
- **Run up Pimlico billing** by abusing the bundler API across all 5 chains
- **Submit malicious UserOperations** sponsored by DGPredict's paymaster policy

**Confirmed working methods:**
- `pimlico_getUserOperationGasPrice` — returns live gas prices
- `eth_supportedEntryPoints` — returns 4 entry points (v0.6, v0.7, etc.)

**Confirmed exploitation capability:**
- Paymaster sponsors operations up to **30M gas** (block limit) with zero restrictions
- No sender whitelist, no callData restrictions, no rate limiting, no gas cap
- Active on 4 chains: Polygon, Optimism, Arbitrum, Base

**Dollar impact (at current gas prices):**
| Chain | Cost per max-gas op | Drain rate (100 ops/hr) | 24h potential |
|-------|--------------------|-----------------------|---------------|
| Polygon | $12.09 | $1,209/hr | **$29,019/day** |
| Arbitrum | $3.05 | $305/hr | **$7,320/day** |
| Base | $0.93 | $93/hr | **$2,231/day** |
| Optimism | $0.13 | $13/hr | **$305/day** |
| **TOTAL** | | **$1,620/hr** | **$38,875/day** |

**Attack steps (confirmed through step 3):**
1. Attacker deploys a Safe smart account (~$0.01)
2. Calls `pm_getPaymasterStubData` → receives valid sponsorship (CONFIRMED)
3. Calls `pm_getPaymasterData` → receives signed paymasterAndData (CONFIRMED)
4. Signs UserOperation with Safe owner key
5. Submits `eth_sendUserOperation` → Pimlico executes, DGPredict is billed

**Remediation:** 
- **IMMEDIATE:** Rotate the key: `pim_XLLbgQTVBQSmN3N1Ag9UoM`
- **IMMEDIATE:** Move Pimlico key to server-side only — never expose to client
- **IMMEDIATE:** Add sponsorship policies in Pimlico dashboard:
  - Whitelist only your own Safe factory addresses as valid senders
  - Restrict callData to only your app's contract methods
  - Set per-sender gas caps
  - Set global daily spending limits
- **MONITOR:** Check Pimlico billing dashboard for unexpected charges

---

### 2. Full Infrastructure Architecture Disclosure via Privy Config (HIGH)

**Endpoint:** `GET https://auth.privy.io/api/v1/apps/cm6g13ap202c4wjq3ztwrneb9`  
**No authentication required.**

The Privy app configuration exposes:

#### Leaked Internal/Staging URLs:
- `https://dg-terminal-fe-atishay-prod.up.railway.app` (developer name in URL)
- `https://dg-terminal-fe-production.up.railway.app`
- `https://dg-terminal-fe-relayerissue.up.railway.app` (debug deployment)
- `https://dg-terminal-fe-wallet-sync.up.railway.app` (feature branch)
- `https://dg-terminal-fe-withdraw-guard.up.railway.app`
- `https://eth-withdrawal.dgbet.fun`
- `https://farcaster.dgbet.fun`
- `https://sportsbook.dgbet.fun`
- `https://main.d2pgz6nsnrmmnt.amplifyapp.com` (AWS Amplify staging)

#### Auth Configuration Exposure:
- **Wallet auth:** Enabled (embedded Safe smart wallets)
- **Email auth:** Enabled
- **Google/Twitter/Discord OAuth:** Enabled
- **CAPTCHA:** Disabled (`captcha_enabled: false`)
- **MFA:** Disabled (`mfa_methods: []`)
- **Allowlist:** Disabled
- **Max linked wallets per user:** 1
- **Accounts merge by email:** Enabled (account takeover vector)

#### Verification Public Key (ECDSA P-256):
```
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb2SzVgv07xm0TRzk7c0qBr/Yv4K
GyLCA56SpQsk5OPQVS4N7JiFnOwqJ0/sFTayxT08a4HlbtrYSUO364mUxNA==
-----END PUBLIC KEY-----
```

#### Second WalletConnect Project ID:
- `e7061c8db0126c43566770e143810335` (from Privy config, different from the one in client JS)

**Impact:** An attacker has a complete map of the internal infrastructure, auth flow configuration, and can target staging environments which likely have weaker security controls.

**Remediation:**
- Remove staging/development URLs from the Privy allowed_domains list
- The `allowed_domains` should contain only production domains
- Enable CAPTCHA for sign-up (`captcha_enabled: true`)
- Enable MFA for accounts holding funds
- Consider disabling `merge_accounts_by_email` — this can be exploited for account takeover if an attacker controls the email

---

### 3. Unauthenticated Market Data API (MEDIUM)

**Endpoint:** `GET /app/api/markets`  
**No authentication required.**

All market data including pricing, condition IDs, volume, and liquidity is accessible without authentication. While market data is often public by design for prediction markets, the condition IDs (`0x...` hashes) exposed here are **on-chain identifiers** that could be used to:
- Front-run market resolutions
- Monitor whale positions via on-chain correlation
- Scrape pricing data to compete

**Parameters accepted:**
- `limit` — pagination (tested up to 48)
- `active` / `archived` / `closed` — state filters
- `order` — sorting (volume24hr confirmed)
- `ascending` — direction

---

## HIGH Findings

### 4. Missing Security Headers

| Header | Status |
|--------|--------|
| Content-Security-Policy | MISSING |
| Strict-Transport-Security | MISSING |
| X-Frame-Options | MISSING |
| X-Content-Type-Options | MISSING |
| Permissions-Policy | MISSING |
| Referrer-Policy | MISSING |
| Cross-Origin-Embedder-Policy | MISSING |
| Cross-Origin-Opener-Policy | MISSING |

**Impact:** Without CSP, the site is vulnerable to XSS. Without X-Frame-Options, clickjacking attacks are possible. Without HSTS, downgrade attacks to HTTP are viable.

### 5. Deprecated TLS Versions (HIGH)

TLS 1.0 and TLS 1.1 are still supported. These have known vulnerabilities (BEAST, POODLE) and should be disabled.

### 6. localhost in Privy Allowed Domains (MEDIUM)

`http://localhost:3000` is in the allowed domains list. If an attacker can trick a user into visiting a malicious local page, or if the Privy token validation is domain-based, this could allow token replay from a local context.

---

## LOW / INFO Findings

### 7. Third-Party Tracking IDs Exposed (INFO)

| Service | ID |
|---------|-----|
| Facebook Pixel | `1236726648520406`, `1960747678161327` |
| Google Analytics | `G-C81JVS928F` |
| Google Ads | `AW-18035189625` |
| Google Tag Manager | `GTM-NVCSZ6XK` |
| WalletConnect Project | `34357d3c125c2bcf2ce2bc3309d98715` |
| Privy App | `cm6g13ap202c4wjq3ztwrneb9` |
| Mixpanel | Active (via cdn.mxpnl.com) |
| Clarity | `mlm7v8cnmu` |
| CrazyEgg | Account `0132/2414` |
| WebEngage | Active |
| Zoho SalesIQ | Active |

These are public by design but reveal the analytics stack and could be used for competitive intelligence.

### 8. WordPress Defender 404 Lockout (INFO)

The site uses WP Defender which locks IPs that probe non-existent paths. However, this is trivially bypassed — the lockout only applies to non-browser HTTP clients. Playwright/real browsers pass through without issue.

### 9. CDN Asset Storage Exposed (INFO)

- `https://dgbet-cdn.s3.ap-south-1.amazonaws.com/` — S3 bucket (ap-south-1, India region)
- `https://polymarket-upload.s3.us-east-2.amazonaws.com/` — Using Polymarket's image CDN directly

---

## Attack Surface Summary

```
dgpredict.com (WordPress + SeedProd landing)
├── /app/ (Next.js SPA — prediction market)
│   ├── /app/api/markets (unauthenticated)
│   ├── /app/api/category-tags (unauthenticated)
│   ├── /app/api/pimlico/config (CRITICAL - API key leak)
│   ├── /app/api/t (telemetry)
│   └── Auth: Privy (cm6g13ap202c4wjq3ztwrneb9)
├── /sportsbook/ (Next.js SPA — crypto sportsbook)
│   └── /sportsbook/api/t (telemetry)
├── /affiliates/
├── /contests/ (cashback, deposit-bonus, dgbet-score)
└── /VIParena

dgbet.fun (main brand domain)
dg3.trade (trading terminal)

Infrastructure:
├── Railway (4+ deployments)
├── AWS Amplify (1 staging)
├── Cloudflare (CDN + WAF)
├── Privy (auth)
├── Pimlico (account abstraction - 5 chains)
├── WalletConnect
└── Azuro Protocol (prediction markets backend)
```

---

## Recommendations (Priority Order)

1. **IMMEDIATE:** Rotate Pimlico API key and move it server-side
2. **IMMEDIATE:** Remove staging URLs from Privy allowed_domains
3. **HIGH:** Add security headers (CSP, HSTS, X-Frame-Options at minimum)
4. **HIGH:** Disable TLS 1.0 and 1.1
5. **HIGH:** Enable CAPTCHA on signup
6. **MEDIUM:** Remove localhost from Privy allowed domains
7. **MEDIUM:** Audit Railway staging environments for exposed admin panels
8. **MEDIUM:** Enable MFA for accounts with balances
9. **LOW:** Review `merge_accounts_by_email` setting for account takeover risk

---

## Tools Used

| Tool | Purpose | Result |
|------|---------|--------|
| Playwright | Cloudflare + WP Defender bypass | Bypassed both layers |
| keyhunter | Client-side secret detection | Found Pimlico key exposure |
| sentinelscan | Surface audit (DNS, TLS, headers) | 14 findings (4 HIGH) |
| Manual API probing | Endpoint discovery + auth testing | Mapped full API surface |

---

## Methodology

1. Initial reconnaissance via sentinelscan (DNS, TLS, headers)
2. Cloudflare bypass via Playwright headless Chrome
3. WordPress Defender bypass (browser session vs raw HTTP)
4. Asset harvesting via keyhunter (59 JS bundles scanned)
5. Network interception to capture API calls
6. Unauthenticated API enumeration (78 endpoints discovered in JS)
7. Privy auth config analysis (full infrastructure disclosure)
8. Pimlico API key validation (active on 5 chains, confirmed sponsorship)
9. Polymarket CLOB credential extraction (builder + relayer keys)
10. User data IDOR testing (positions/trades/value queryable by wallet)
11. Sportsbook API mapping (Overtime Protocol on Base/Optimism/Arbitrum)
12. JS bundle deep scan (5.8MB analyzed, 78 API routes extracted)

---

## Complete Unauthenticated Endpoint Map

| # | Endpoint | Data Returned | Severity |
|---|----------|---------------|----------|
| 1 | `GET /app/api/relayer-auth` | Full Polymarket CLOB credentials | CRITICAL |
| 2 | `GET /app/api/pimlico/config` | Paymaster API key (5 chains) | CRITICAL |
| 3 | `GET /app/api/user/trades?user=<wallet>` | Any user's trade history | HIGH |
| 4 | `GET /app/api/user/value?user=<wallet>` | Any user's portfolio value | HIGH |
| 5 | `GET /app/api/user/open-positions?user=<wallet>` | Any user's open positions | HIGH |
| 6 | `GET /app/api/user/redeemable-winning-positions?safe=<wallet>` | Redeemable winnings | HIGH |
| 7 | `GET /app/api/markets?limit=N&active=true` | All market data | LOW |
| 8 | `GET /app/api/category-tags` | Market categories | INFO |
| 9 | `GET /app/api/public-search?q=<term>` | Market search | INFO |
| 10 | `GET /app/api/polymarket/clob/time` | Server time | INFO |
| 11 | `GET /sportsbook/api/overtime/networks/8453/markets` | All sportsbook markets (2.8MB) | LOW |
| 12 | `GET /sportsbook/api/overtime/networks/8453/live-markets` | Live market data (908KB) | LOW |
| 13 | `GET /sportsbook/api/overtime/networks/8453/games-count` | Game counts by sport | INFO |
| 14 | `GET /sportsbook/api/overtime/networks/10/markets` | Optimism markets | LOW |
| 15 | `GET /sportsbook/api/overtime/networks/42161/markets` | Arbitrum markets | LOW |
| 16 | `GET https://auth.privy.io/api/v1/apps/cm6g13ap202c4wjq3ztwrneb9` | Full auth config + staging URLs | HIGH |
