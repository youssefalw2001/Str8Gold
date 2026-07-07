# Str8Gold — Web3 Audit Toolkit

Two complementary audit tools for Web3 / Solana front-ends you own or have written authorization to test.

- **SentinelScan** — broad site posture (TLS, headers, exposure, DOM security, DNS, drainer signatures)
- **KeyHunter** — validated crypto-key leak hunting (cryptographic validation + on-chain proof-of-life)

---

## KeyHunter

Sharp-focus tool for confirmed private-key and API-key leaks. Every candidate goes through cryptographic validation before it counts as a finding, and every validated key can be checked on-chain for actual activity.

### Confidence tiers

| Tier | Meaning |
|---|---|
| `pattern` | Regex match only — not treated as a leak on its own |
| `test_vector` | Cryptographically valid but a well-known public test key (Anvil, canonical BIP39 test seed) |
| `crypto_valid` | Cryptographically valid (ed25519 / secp256k1 / BIP39 checksum) |
| `api_confirmed` | Provider returned 200 to a live probe with the leaked key |
| `active_on_chain` | Derived address has non-zero balance or transaction history |

### Detection

- **Solana keypairs** — base58 (87–88 chars) and 64-int JSON arrays, validated by deriving the ed25519 public key from the private half and comparing to the claimed public half.
- **EVM private keys** — 32-byte hex validated against the secp256k1 curve order; EIP-55 checksum address derived.
- **BIP39 mnemonics** — full wordlist + checksum verification; ETH and SOL addresses derived from the seed for optional balance checking.
- **Provider API keys** — Helius, Alchemy, Infura, QuickNode, Moralis, Etherscan; each with a live `--probe-apikeys` verifier that sends a minimal read request.
- **Wayback pass** — `--wayback` also scans historical bundle snapshots from archive.org, where "rotated" keys frequently still live.

### Usage

```bash
pip install -r requirements.txt

# Fastest: offline validation only
python -m keyhunter https://yoursite.example --no-onchain

# Full run — cryptographic validation + on-chain proof-of-life
python -m keyhunter https://yoursite.example --json report.json

# Include historical bundles + active API-key probing
python -m keyhunter -f targets.txt --wayback --probe-apikeys --json full.json
```

Exit code `1` when leaks at `--fail-on` confidence tier or above are found (default: `active`).

---

# SentinelScan

Web3 site vulnerability assessment engine. Runs against sites you own or have written authorization to test.

## What it finds

- **Transport posture** — expired/near-expiry TLS certs, TLS 1.0/1.1 support, missing security headers, weak CSP, HSTS gaps, HTTP-to-HTTPS redirect gaps, CORS misconfiguration.
- **Exposure** — `.env*`, `.git/*`, `keypair.json`, `id.json`, `mnemonic.txt`, `seed.txt`, `wallet.json`, `wp-config.php`, backup archives, exposed source maps, admin/debug endpoints.
- **Secret leaks in client bundles** — Solana base58 private keys, Solana keypair arrays, Ethereum private keys, BIP39 mnemonics, PEM blocks, Helius / Alchemy / Infura / QuickNode / Moralis / WalletConnect / Etherscan / Solscan keys, AWS/GCP/Stripe/GitHub/Slack/Discord/Telegram tokens, DB connection strings.
- **Web3-specific risk signals** — `setApprovalForAll`, `permit()`, `signAllTransactions`, `eth_signTypedData` usage patterns; obfuscator.io / `eval(atob(...))` patterns; known drainer sink addresses; drainer-kit infrastructure hosts; public RPC usage from the client.
- **DOM security** — missing Subresource Integrity on external scripts, unsandboxed iframes, `postMessage` handlers without origin validation, inline event handlers, tabnabbing vectors.
- **DNS posture** — missing SPF/DMARC/CAA; dangling CNAMEs matching subdomain-takeover fingerprints.
- **Non-destructive injection probes** — reflected XSS on existing query params, open redirect via existing query params. Disabled with `--no-injection`.

## Install

```bash
pip install -r requirements.txt
```

Python 3.11+ required.

## Usage

```bash
# Single target
python -m sentinelscan https://yoursite.example --html report.html --json report.json

# Multiple targets from a file (one URL per line, # for comments)
python -m sentinelscan -f targets.txt -c 40 --html audit.html --json audit.json

# Passive-only (skip active probes)
python -m sentinelscan -f targets.txt --no-injection --severity-min MEDIUM
```

Exit code is `1` when any HIGH or CRITICAL finding was recorded — wire it into CI to fail builds on regressions.

## Configuration

`sentinelscan/config.py` holds the tunables:

- `SENSITIVE_PATHS` — enumeration list for the exposure module.
- `SECRET_PATTERNS` — regexes for secret detection; add provider-specific patterns as you onboard new services.
- `DRAINER_JS_SIGNATURES` — client-side patterns flagged for manual audit.
- `KNOWN_DRAINER_ADDRESSES`, `SUSPICIOUS_HOSTS` — ship with placeholders. Wire these to a live feed (ScamSniffer, Chainabuse, Blowfish) to catch active compromise on your bundles the moment attacker infrastructure appears in a released feed.
- `TAKEOVER_FINGERPRINTS` — CNAME-target -> service map for subdomain takeover detection.

## Authorization

Run this only against systems you own or have written authorization to test. Unauthorized scanning of third-party systems is prohibited and out of scope for this tool.

## License

Choose a license before publishing.
