# voucher

Gift card / promo code / referral fuzzer. Automated defensive testing for the voucher-family attack surfaces most companies never audit.

## What it does

Given 3+ sample codes and one or more voucher endpoints, `voucher` runs five audits:

### 1. Space detection
Infers the format: charset (digits / alnum / hex / base32 / base58), length range, delimiter, group template (`XXXX-XXXX-XXXX-XXXX`), Luhn checksum presence, and total combination count. Reports whether the space is brute-forceable at 20 rps.

### 2. Predictability analysis
- Sequential detection (arithmetic progression in base-10, base-16, base-36)
- Timestamp-derived detection (leading N chars decode to a plausible unix timestamp within the last 5 years)
- Fixed prefix / suffix (issue batch fingerprint)
- Shannon entropy + chi-squared uniformity
- Composite predictability score

Predictability >= 0.5 flags HIGH. Sequential codes flag CRITICAL — attacker can generate valid codes without any brute force.

### 3. Balance-check enumeration
Sends N random codes to the balance endpoint. Reports:
- How many were flagged as "valid" (positive hit rate)
- Whether the server ever rate-limited during the sweep
- Sample of hits

Any positives from random enumeration flags CRITICAL — the code space is either too dense or the balance endpoint doesn't distinguish "invalid" from "empty."

### 4. PIN brute-force
Given a known valid code with PIN protection, brute the PIN space. Detects lockout (HTTP 429/423/403 or body containing "locked" / "too many attempts"). Reports:
- If any PIN succeeded (CRITICAL)
- If no lockout observed after 100+ attempts (HIGH)

### 5. Redemption race
Uses `deadlock`'s HTTP/2 single-packet racer to fire N concurrent redeem requests for the same code. Reports the outcome:
- IDEMPOTENT: only 1 succeeded (correct)
- VULNERABLE_DUPLICATE: >1 succeeded → double-spend confirmed
- SILENT_MULTIPLE: all identical 2xx → possibly all applied

## Usage

```bash
# samples.txt has 3+ known codes, one per line
python -m voucher \
    --samples-file samples.txt \
    --balance-endpoint 'https://target/api/balance?code=CODE' \
    --redeem-endpoint 'https://target/api/redeem' \
    --pin-endpoint 'https://target/api/redeem?code=CODE&pin=PIN' \
    --known-code 'GC-1234-5678-9012' \
    --pin-length 4 \
    --enum-tries 200 \
    --race-concurrency 20 \
    --json voucher.json --html voucher.html
```

`CODE` and `PIN` placeholders in endpoint templates get substituted.

Exit code `1` when any HIGH or CRITICAL fires.

## Authorization

Balance enumeration and PIN brute-force generate real load and can trip legitimate fraud-defense systems. Run only against gift-card / promo systems you own or have explicit written authorization to test.
