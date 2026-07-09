# greed

Economic-abuse business-logic fuzzer. Give it a HAR export of an authenticated flow — greed classifies every parameter by economic role and replays the request with role-aware mutations focused on values that break economic invariants.

## What it tests

### Parameter classification

Every query param, form field, and JSON body leaf is classified by name regex into a role:

| Role | Example names | Mutations run |
|---|---|---|
| `amount` | amount, total, subtotal, charge, refund, payout, fee | zero, negative, sub-cent, int64 max/min, scientific notation, comma-formatted, NaN, Infinity |
| `discount` | discount, coupon, promo, voucher, off_percent | 100%, 101%, 200%, 999%, negative, zero |
| `quantity` | qty, quantity, count, num_items | 0, -1, 999999, int32 overflow, fractional, scientific |
| `price` | price, unit_price, cost | 0, 0.01, negative, huge |
| `currency` | currency, curr, ccy | swap USD→IDR, unknown ISO, empty, lowercase, trailing space |
| `user_id` | user_id, owner_id, customer_id, uid, sub | admin IDs (1, 0, "admin"), null-UUID, path traversal |
| `object_id` | order_id, invoice_id, payment_id, ref, reference | increment/decrement (BOLA probe) |
| `role` | role, roles, permission, isAdmin, user_type | "admin", "superuser", "root", `["admin"]`, `true`, `{admin:true}` |
| `email` | email, user_email | attacker@evil.example, admin@target.example |
| `url` | redirect_uri, callback, return_url | attacker.example, protocol-relative, javascript:, confusion suffix |

### Attack classes it kills

- Amount tampering (checkout accepts amount=0.01 on a $500 order)
- Discount stacking (coupon=100% on stackable coupons)
- Price parameter trust (client sends price, server accepts)
- Quantity overflow (buy -1 items to receive credit)
- BOLA / IDOR (increment order_id, get someone else's data)
- Mass assignment (`{"role":"admin"}` in a user update body)
- Currency confusion (100 USD interpreted as 100 IDR)
- Redirect abuse (redirect_uri to attacker.example)
- HTTP verb tampering (GET on a POST-only auth-checked endpoint)

## Detection

For each mutation, greed diffs the response against a baseline of the original request. A mutation is flagged when:
- The server returns 2xx AND the mutated value belongs to a dangerous role (amount/discount/price/id/role) — meaning the economic invariant wasn't enforced
- Verb tamper returns 2xx where the original method returned 401/403

Severity is role-aware: amounts with `negative`/`over_100` mutations flag CRITICAL; role injections flag CRITICAL; BOLA-style ID mutations flag HIGH.

## Usage

### 1. Capture a HAR

In Chrome DevTools:  Network → tick "Preserve log" → do your authenticated flow → right-click → Save all as HAR.

### 2. Run greed

```bash
# Replay every request in the HAR with all applicable mutations
python -m greed --har flow.har --json greed.json --html greed.html

# Scope to a URL pattern
python -m greed --har flow.har --filter '/api/(checkout|refund|redeem)' \
    --json greed.json --html greed.html

# Limit request count for a quick sweep
python -m greed --har flow.har --limit 20
```

Exit code `1` when any HIGH or CRITICAL finding fires — wire into CI or bounty triage.

## Authorization

Run against systems you own or have written authorization to test. greed produces working PoC values (exact URLs and payloads) intended for authorized testing.
