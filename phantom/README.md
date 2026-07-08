# phantom

OAuth 2.0 / OIDC / SAML attack framework. Automates the documented attack surface for the three most common SSO / delegated-auth protocols.

## What it tests

### OAuth 2.0 / OIDC

**redirect_uri validation bypasses** (15 variants):
- Suffix confusion (`legit.com.attacker.com`)
- Prefix confusion (`attacker.legit.com`)
- Userinfo fragment (`legit.com@attacker.com`)
- Path traversal
- Open-redirect chain
- Scheme downgrade (HTTPS→HTTP)
- Non-http schemes (`javascript:`)
- Protocol-relative (`//attacker.com`)
- Unicode homograph
- URL-encoded slash
- Direct IP
- Port confusion
- Null-byte injection
- Fragment target trick (`#@attacker.com`)
- Extra-query trick (`?redirect_to=attacker.com`)

**state parameter probes:**
- Missing state
- Empty state
- Trivial/predictable state

**PKCE probes:**
- Downgrade to `plain` when S256 is supported
- PKCE omitted entirely for public clients

**Token endpoint:**
- Attempt code-for-token exchange without client authentication

**OIDC discovery hygiene:**
- Missing S256 support
- Implicit flow still advertised
- Missing jwks_uri

### SAML

- 8 XSW (XML Signature Wrapping) variants injected against the ACS endpoint (requires a real signed assertion input)
- Fully unsigned SAML response probe — flags endpoints that don't verify signatures at all

## Detection

For redirect probes: watches the 302 `Location` header for the attacker host. Any leak flags CRITICAL/HIGH.

For state / PKCE probes: watches for authorization codes being returned despite the vulnerability trigger.

For SAML: watches for redirects to authenticated areas (dashboard, home, app) or success-language in the response body.

## Usage

```bash
# OAuth/OIDC audit (requires a registered client and its legitimate redirect_uri)
python -m phantom \
    --url https://target.example \
    --client-id my-client-id \
    --redirect-uri https://legit-app.example/callback \
    --json phantom.json --html phantom.html

# Plus SAML XSW (requires a real signed SAMLResponse in base64)
python -m phantom \
    --url https://target.example \
    --client-id my-client-id \
    --redirect-uri https://legit-app.example/callback \
    --saml-response-file signed_response.b64 \
    --json phantom.json --html phantom.html
```

The tool discovers OIDC configuration at `/.well-known/openid-configuration` if available, falls back to probing common `/oauth/authorize`, `/oauth2/authorize`, `/connect/authorize`, `/token` endpoints.

Exit code `1` when any HIGH or CRITICAL finding is recorded.

## Authorization

Run only against SSO providers or applications you own or have written authorization to test. The redirect_uri probes send requests that could be logged as attempted account takeovers — use only against authorized targets.
