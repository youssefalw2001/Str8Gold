# wraith

Auth token bypass matrix scanner. Runs 47 documented JWT / session / request-layer attacks against every auth-gated endpoint on a target site and reports which mutation grants access, with a curl reproduction.

## What it tests

### JWT header attacks (`wraith.mutations.jwt_header`)
- `alg: none` in 4 case variants (none / None / NONE / nONe)
- RS/ES → HS algorithm confusion using the server's public key as HMAC secret (HS256/HS384/HS512)
- `kid` injection: SQLi, path traversal to /dev/null and predictable files, SSRF, command injection
- `jku` / `x5u` URL swap to attacker-controlled JWKs
- Embedded `jwk` in header (attacker's key inline)

### JWT claim tampering (`wraith.mutations.jwt_claims`)
- `exp` bumped to year 2286
- `exp` claim removed entirely
- `nbf` set to 0
- `iss` forgery
- `aud` array injection
- `sub` / `user_id` forgery to common admin identifiers (`1`, `0`, `admin`, `administrator`, `root`)
- Role claim injection across every common name (`role`, `roles`, `scope`, `permissions`, `isAdmin`, `is_staff`, `is_superuser`)

### JWT signature attacks (`wraith.mutations.jwt_signature`)
- Empty signature (`header.payload.`)
- Missing signature segment (`header.payload`)
- Truncated signature (half length)
- Weak HS256 secret dictionary brute + re-sign with escalated payload
- Non-HS to HS256 downgrade with empty/weak secret

### Session & cookie audit (`wraith.mutations.session`)
- Shannon entropy analysis of session tokens
- Chi-squared uniformity check
- Sequential-ID detection (base-16 and base-36 arithmetic progression)
- Cookie flag audit: `HttpOnly`, `Secure`, `SameSite`, `Path`, `Domain`
- Refresh token rotation check

### Request-layer attacks (`wraith.mutations.headers`)
- IP spoofing via 15 header names × 3 target IPs (127.0.0.1, localhost, 169.254.169.254)
- `X-Original-URL` / `X-Rewrite-URL` / `X-Override-URL` ACL bypass
- HTTP verb tampering (PUT, PATCH, DELETE, HEAD, OPTIONS, TRACE)
- `X-HTTP-Method-Override` verb bypass
- Authorization header case sensitivity (`authorization` vs `Authorization`)
- Basic auth with empty user:pass
- Duplicate Authorization headers
- Bearer token in query string

## Detection method

For each endpoint, wraith captures three baselines:
- **unauth**: no token
- **auth_valid**: the user's known-good token
- **auth_invalid**: a garbage token

A mutation is flagged as a bypass when its response signature matches `auth_valid` and differs from both `unauth` and `auth_invalid`. This eliminates the false positives that plague naive "any 200 = success" scanners.

Response signatures denoise CSRF tokens, timestamps, request IDs, and hex hashes before hashing.

## Usage

```bash
# Basic run — auto-discovers endpoints from crawl + admin wordlist
python -m wraith --url https://target.example --token "eyJ..." \
    --json wraith.json --html wraith.html

# Cookie-based session
python -m wraith --url https://target.example \
    --token "session=abc123..." --auth-header Cookie

# Enable algorithm-confusion tests (requires server public key)
python -m wraith --url https://target.example --token "eyJ..." \
    --public-key-file /path/to/server.pub

# Enable jku/x5u tests (requires attacker-controlled JWKs endpoint)
python -m wraith --url https://target.example --token "eyJ..." \
    --jwks-url https://attacker.example/.well-known/jwks.json

# Custom weak-secret dictionary
python -m wraith --url https://target.example --token "eyJ..." \
    --extra-secrets-file /path/to/secrets.txt
```

Exit code `1` when any HIGH or CRITICAL finding is recorded — wire into CI.

## Authorization

Run this only against systems you own or have written authorization to test. wraith produces working bypass artifacts (crafted tokens, curl reproductions) — the tool is designed for authorized red-team, bug bounty, and internal audit.
