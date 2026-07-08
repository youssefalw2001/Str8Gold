# deadlock

HTTP/2 single-packet race condition + state-machine framework.

## What it does

Two primitives:

### 1. Single-packet HTTP/2 burst
Opens one TLS+H2 connection, prepares N stream frames, and writes them all in a single `socket.send()` call after the H2 preface completes. The body-last-byte trick (send `body[:-1]` first, then send all last-bytes in a single write) forces the server to receive N requests within microseconds of each other.

This is the technique Portswigger's Turbo Intruder made famous — deadlock ships it as a plain Python framework, no Burp dependency.

Falls back to concurrent HTTP/1.1 if the target refuses H2 or the `h2` library is missing.

### 2. State-machine flow probes
Given a business flow expressed as an ordered JSON list of request steps, deadlock enumerates and runs every out-of-band variant:
- **SKIP**: drop step N, run the rest
- **REORDER**: swap step N and N+1
- **REWIND**: after step N, re-run an earlier step
- **DUPLICATE**: run step N twice
- **PARALLEL_DUPLICATE**: burst step N via racer

Any variant where an "unreachable" step returns 2xx is flagged as a state-machine violation.

## Target attack classes

- Gift card / promo code double-redemption
- Coupon stacking (one coupon applied N times)
- Signup bonus farming (create-then-immediately-refund loops)
- Referral bonus multi-claim
- Withdrawal duplication (submit + cancel + resubmit)
- Order/payment race after cart mutation
- Password reset token multi-use
- Rate-limit skirting via idempotent operation rerun
- Business flow skipping (skip payment step, still get order)

## Usage

### Race a single endpoint

```bash
# 20 concurrent redemption requests via HTTP/2 single-packet
python -m deadlock race \
    --url https://target.example/api/redeem \
    --method POST \
    --header "Authorization: Bearer eyJ..." \
    --header "Content-Type: application/json" \
    --data '{"code":"BONUS50"}' \
    --concurrency 20 \
    --json race.json --html race.html
```

Verdicts:
- `IDEMPOTENT` — 1 success + N-1 rejections (correct behavior)
- `VULNERABLE_DUPLICATE` — >1 successes (state raced)
- `SILENT_MULTIPLE` — all identical 2xx (may all have applied)
- `NOISY` — mixed responses; manual review needed

### Probe a state-machine flow

```bash
# spec.json:
# [
#   {"name": "signup", "method": "POST", "url": "https://t/api/signup",
#    "body": "{\"email\":\"a@a.com\"}", "expect_status": 201},
#   {"name": "confirm", "method": "GET", "url": "https://t/api/confirm?token=...",
#    "expect_status": 200},
#   {"name": "upgrade", "method": "POST", "url": "https://t/api/upgrade-plan",
#    "expect_status": 200}
# ]

python -m deadlock flow --spec spec.json --json flow.json --html flow.html
```

Reports every variant that produced an unexpected 2xx.

## Requirements

Depends on `h2` (for single-packet) and `aiohttp` (for fallback). Add to requirements.txt.

## Authorization

Run only against systems you own or have explicit authorization to test. deadlock produces working race PoC artifacts intended for authorized red-team, bug bounty, and internal audit engagements.
