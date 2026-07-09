# siphon

GraphQL abuse framework. Runs the full economic-abuse test suite against any GraphQL endpoint.

## What it tests

1. **Introspection.** Attempts the full `__schema` introspection query. If disabled, falls back to Clairvoyance-style enumeration: bombards the endpoint with malformed field probes and parses "Did you mean X?" error suggestions to leak field names.

2. **Field-level auth diff.** Every candidate mutation is sent WITHOUT the auth header. If it returns `data` (not `errors`), the field skipped the auth check.

3. **Alias flood.** Builds `mutation { a1: redeem(code:"X") a2: redeem(code:"X") ... a100: redeem(code:"X") }` — one HTTP request, 100 executions. Bypasses per-request rate limits and per-request promo budgets.

4. **JSON array batching.** Sends `[{query:...}, {query:...}, ...]` in one POST. Same abuse class, different transport.

5. **Depth-bomb DoS surface.** Probes for query depth limits by sending a 20-level nested query. Reports if accepted.

6. **CSRF via GET.** Some GraphQL servers accept mutations over GET when a `query` param is present — turns any `<img src=...>` into a CSRF vector.

## Economic-abuse targeting

The `introspect.rank_mutations()` function ranks mutations by name similarity to known economic operations: `redeem`, `apply`, `claim`, `credit`, `refund`, `upgrade`, `activate`, `issue`, `mint`, `airdrop`, `transfer`, `withdraw`, `giftCard`, `referral`, `impersonate`, `elevate`, `makeAdmin`. Alias flood / batch / field-auth probes are pointed at the top-ranked mutations first — the ones that would actually move money.

## Usage

```bash
# Endpoint known
python -m siphon --url https://target.example/graphql \
    --token "eyJ..." --aliases 100 --depth 20 \
    --json siphon.json --html siphon.html

# Discover endpoint from site root
python -m siphon --url https://target.example --discover \
    --token "eyJ..." --json siphon.json

# High-volume run
python -m siphon --url https://target/graphql --aliases 1000 \
    --max-mutations 20 --html siphon.html
```

Exit code `1` when any HIGH or CRITICAL finding fires.

## Authorization

Run against GraphQL endpoints you own or have written authorization to test. Alias-flood and array-batching attacks are load-generating — they can trip rate limits and, in the worst case, deplete the target's promo budget in one request. Only run against authorized targets.
