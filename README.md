# Str8Gold

Application security audit toolkit. Eleven focused tools for testing auth, business logic, race conditions, cache behavior, GraphQL, OAuth/SAML, smart contracts, and client-side secret exposure.

Built for authorized red-team engagements, bug bounty, and internal security audits.

## Requirements

- Python 3.11+
- See `requirements.txt` for dependencies

```bash
pip install -e .
```

## Tools

| Tool | Purpose | Entry point |
|------|---------|-------------|
| **sentinelscan** | Surface-level web security scanner (DNS, TLS, secrets, DOM, JS analysis) | `python -m sentinelscan` |
| **keyhunter** | Client-side secret harvester — live bundles + Wayback Machine snapshots | `python -m keyhunter` |
| **meridian** | Threat attribution engine — expand any IoC into a campaign graph | `python -m meridian` |
| **wraith** | Auth bypass matrix scanner — 47 JWT/session/header attacks per endpoint | `python -m wraith` |
| **deadlock** | HTTP/2 single-packet race condition + state-machine flow prober | `python -m deadlock` |
| **hydra** | Cache poisoning, request smuggling, and HTTP desync detection | `python -m hydra` |
| **greed** | Economic-abuse business logic fuzzer (HAR replay with role-aware mutations) | `python -m greed` |
| **siphon** | GraphQL abuse framework (alias flood, batching, depth-bomb, field-auth diff) | `python -m siphon` |
| **voucher** | Gift card / promo code / referral system fuzzer | `python -m voucher` |
| **phantom** | OAuth 2.0 / OIDC / SAML attack framework | `python -m phantom` |
| **omen** | Smart-contract rugpull / honeypot detector (EVM + Solana) | `python -m omen` |

## Shared infrastructure

`commonkit/` provides:
- `session.py` — aiohttp session builder with connection pooling, UA rotation, and `managed_session()` context manager
- `cache.py` — SQLite-backed lookup cache with TTL, `get_or_fetch()`, `purge_expired()`, and `stats()`
- `retry.py` — Async retry with exponential backoff + jitter for transient failures
- `cli.py` — Shared CLI argument groups (`add_output_args`, `add_tls_args`), `setup_logging`, and `emit_report` / `write_reports` formatters
- `report.py` — Finding model with severity levels, JSON + HTML report export
- `jwt_util.py` — Manual JWT encode/decode/sign for crafting attack tokens
- `diff.py` — Response comparison for baseline/mutation analysis
- `wordlists.py` — Brute-force wordlists

## Quick examples

### Race-test an endpoint

```bash
python -m deadlock race \
    --url https://target.example/api/redeem \
    --method POST \
    --header "Authorization: Bearer eyJ..." \
    --data '{"code":"BONUS50"}' \
    --concurrency 20 \
    --json race.json
```

### Scan for leaked secrets in JS bundles

```bash
python -m keyhunter --url https://target.example --wayback --json keys.json
```

### Auth bypass matrix scan

```bash
python -m wraith --url https://target.example --token "eyJ..." --json wraith.json
```

### Expand a suspicious domain into a campaign graph

```bash
python -m meridian expand suspect.example --depth 3 --html graph.html
```

### Fuzz business logic from a HAR capture

```bash
python -m greed --har checkout-flow.har --json greed.json
```

### Audit a Solana token for rug signals

```bash
python -m omen --address <mint_address> --chain solana --json omen.json
```

Solana probes include: mint/freeze/upgrade authority checks, Token-2022 extension analysis (transfer fees, permanent delegate, close authority, default frozen state), holder concentration (top-20), authority wallet age, and metadata URI validation.

### Audit an EVM contract

```bash
python -m omen --address 0x... --chain ethereum --json omen.json
```

## Architecture

Each tool follows the same pattern:
1. `cli.py` — argparse entry point
2. One or more attack/collection modules
3. An orchestrator that coordinates execution
4. Findings emitted via `commonkit.report.Finding`

Dependencies flow one direction: tools depend on `commonkit`, never on each other.

## Exit codes

All tools follow a consistent exit code convention:

| Code | Meaning |
|------|---------|
| **0** | Clean — no HIGH or CRITICAL findings |
| **1** | Findings — at least one HIGH or CRITICAL severity finding |
| **2** | Error / special — tool-specific (e.g. omen `LIKELY_RUG` verdict, bad input, missing requirements) |

## Authorization

Every tool in this repo is designed for **authorized testing only**. Run against systems you own or have explicit written permission to test.

## License

Private. All rights reserved.
