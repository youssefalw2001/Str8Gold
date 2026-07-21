# DGPredict deeper security assessment — 21 July 2026

## Scope and safety boundary

This assessment covers `dgpredict.com` and the deployment names already documented in the local incident material. Validation was deliberately non-destructive: unauthenticated HTTP requests only, a zero-address control value for user routes, and an invalid synthetic bearer token. No provider credential was used, no wallet was accessed, no user operation or trade was submitted, and no customer data was retrieved.

The application source, server-side configuration, cloud logs, and provider dashboards were not available locally. Findings below distinguish confirmed exposure from risks that require controlled owner-side testing.

## Executive outcome

Two **confirmed P0 credential-exposure defects remain live**. Both responses are available without a valid session, and providing an invalid bearer token does not change that behavior. Treat all credentials previously returned by these routes as compromised. Rotation alone is insufficient until the responses no longer contain secrets and client bundles no longer embed them.

The reported user-data IDOR remains plausible but is **not yet confirmed** in this pass: the zero-address control received empty/default responses. It must be tested using two owner-controlled accounts with distinct data, never customer wallets.

## Confirmed findings

### F-01 — P0 / Critical: unauthenticated relayer credential disclosure

**Location:** `GET /app/api/relayer-auth`

**Evidence:** On 21 July 2026, the route returned HTTP 200 with JSON containing six credential-related fields. The response was unchanged in status, content type, and size when sent with an invalid synthetic bearer token. The route is dynamic and does not advertise a protective authentication challenge.

**Impact:** Any visitor can retrieve material intended for the relayer/builder integration. Even where a particular credential is inactive, its public availability is an incident: a subsequent activation, credential reuse, account registration, or permissive backend policy could permit unauthorized third-party API activity or account impersonation.

**Required remediation — before restoring functionality:**

1. Disable the route or change it to return only non-sensitive, public configuration.
2. Revoke and rotate every credential ever delivered by this route; do not test old credentials from a client or a workstation.
3. Remove secrets from browser bundles, environment variables prefixed for client delivery, logs, artifacts, and incident reports.
4. Keep provider credentials in server-only secret storage and have the server perform the minimum required action under an application authorization check.
5. Review provider audit logs for the full exposure period, then alert on use of revoked credentials.

**Acceptance test:** a request without a session and a request with an invalid token must both return `401` or `404`, contain no credential-shaped fields, and have no client bundle containing the old values or field names.

### F-02 — P0 / Critical: unauthenticated paymaster/provider configuration disclosure

**Location:** `GET /app/api/pimlico/config`

**Evidence:** On 21 July 2026, the route returned HTTP 200 with two service URL fields, without a valid session. The same response status, type, and size was returned with an invalid synthetic bearer token.

**Impact:** The route exposes a provider access path that can be connected to application-funded account-abstraction operations. This is sufficient to treat the key as compromised. The prior report asserts permissive sponsorship; that assertion was **not re-executed** here, so current sponsorship policy and financial impact need owner-side dashboard verification.

**Required remediation — immediately:**

1. Disable the response and revoke/rotate the provider key.
2. Configure provider-side sponsorship defenses independent of the web application: allowlist approved account factories or senders; allow only the exact destination contracts and method selectors required by the product; cap call and verification gas; apply per-account, per-IP, and global budget/rate limits; set hard daily spend ceilings and billing alerts.
3. Require a server-issued, short-lived authorization for every sponsorship request and bind it to the authenticated user, expected account, chain, nonce, target, selector, and maximum gas.
4. Reconcile provider invoices, user-operation logs, and EntryPoint events over the exposure window. Preserve evidence before revocation.

**Acceptance test:** unauthenticated requests return `401`/`404` and no provider key appears in browser traffic or bundles. A controlled account should receive sponsorship only for an allowed app action; a different sender, target, selector, chain, or gas limit must be rejected without charge.

### F-03 — P1 / High pending confirmation: probable cross-wallet data authorization failure

**Locations:**

- `/app/api/user/trades?user=...`
- `/app/api/user/value?user=...`
- `/app/api/user/open-positions?user=...`
- `/app/api/user/redeemable-winning-positions?safe=...`

**Evidence:** Each route returned HTTP 200 JSON without a valid session; using a zero-address control yielded empty/default data, so no third-party data was accessed in this test.

**Risk:** If these handlers use the query value directly rather than a server-verified ownership binding, anyone could enumerate wallet-linked trading and position data.

**Controlled confirmation procedure:** create two test users, A and B, with different test-only positions; authenticate as A; request B's wallet through each route; verify that the response is `403` or contains only A's data. Repeat with no session, invalid token, different capitalization, malformed values, and a linked smart-wallet address. Do not use customer or production-funded accounts.

**Required remediation:** derive the permitted wallet(s) from the authenticated server session and verified account-link records; ignore arbitrary wallet identifiers for self-service routes; enforce authorization before database or upstream queries; return a uniform `404`/`403` and rate-limit wallet lookup attempts.

### F-04 — P1 / High exposure-management gap: publicly reachable non-production deployments

**Evidence:** Five already-known Railway deployment hostnames responded with HTTP 307 and the known Amplify host responded with HTTP 308. This proves public reachability, not a compromise.

**Risk:** Preview, incident, wallet-sync, and withdrawal-related deployments often carry drifted authentication, test secrets, debug behavior, or unpatched dependencies.

**Required remediation:** inventory all active hosting projects and domains; delete obsolete previews; require platform authentication or private networking for anything non-production; eliminate production secrets from previews; configure a single approved production allowlist in the identity provider; and alert on new public deployment URLs.

## Secondary confirmed hardening gap

The root page response lacked the following commonly expected browser security headers in the observed response: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, and frame-embedding protection. This does not itself prove an exploit, but it increases impact if an XSS, injection, or UI-redress issue exists.

Set these centrally at Cloudflare/origin, validate that application routes do not override them, and roll out CSP in report-only mode before enforcement. Use `frame-ancestors` in CSP (and legacy `X-Frame-Options`) if framing is not an intended feature.

## Containment plan — first 24 hours

1. Page the owner of the relayer and provider accounts; preserve logs and snapshots before changes.
2. Disable the two exposed response paths at the edge or application layer. A generic 404 is safer than returning configuration.
3. Revoke/rotate the exposed provider and relayer credentials from an owner console. Do not use values copied from prior reports to test whether they work.
4. Restrict or delete non-production public deployments.
5. Search every repository, CI artifact, hosting build log, issue, and documentation attachment for the old secret values and the two sensitive API response field sets. Remove them; if any repository was shared, purge history and rotate again.
6. Review provider, relayer, and cloud audit logs for anomalous access and submit a dated incident record.
7. Deploy temporary global budgets, rate limits, and alert thresholds before re-enabling sponsored operations.

## What is needed to find the next real critical issue

The next stage cannot be reliable from public endpoints alone. Provide a time-boxed test environment or test accounts and the server-side routes/configuration for the following asset-moving flows:

1. Sign-up, social login, email verification, account linking and merge logic.
2. Deposits, withdrawals, redemptions, settlement, referral/bonus credits, and cashback.
3. Smart-account creation, sponsorship authorization, relayer dispatch, and chain switching.
4. Admin/support actions that alter balances, limits, KYC, addresses, or identity links.
5. Provider dashboards/log exports and current sponsorship policies, with secrets redacted.

For each flow, create two controlled roles with disjoint wallets and balances. The review should then test authorization and state transitions at the server/API layer, race conditions only on test balances, and contract invariants on a fork or testnet. That produces reproducible critical findings without risking funds or customer data.

## Current validation record

- Direct unauthenticated requests to the two P0 routes: HTTP 200, JSON responses observed.
- Direct requests with invalid synthetic bearer token: same HTTP 200 response characteristics.
- User routes with zero-address control: HTTP 200 and empty/default payload shapes; no user data collected.
- Known public deployment roots: redirects observed only; no login, API, admin, or debug endpoint probing performed.
- No external provider calls, credential use, funded operations, trades, order placement, or transaction submission occurred.


## Phase 2 — passive asset and route review

A second read-only review harvested the current public client assets for `/app` and `/sportsbook` (85 and 74 assets respectively). It used no credentials, wallet access, provider requests, customer identifiers, transactions, or state-changing requests.

### Confirmed additional surface

- The public application bundle references local account, market, relayer, paymaster, and user-data route families. The high-risk local routes include the existing relayer/paymaster responses and additional user activity/position routes.
- `GET /app/api/user/activity` and `GET /app/api/user/positions`, each supplied with an all-zero wallet control, returned HTTP 200 JSON empty arrays without authentication. This expands the **pending IDOR test set**; it does not prove disclosure because no real wallet or customer data was requested.
- The sportsbook bundle exposes account, profile, sponsorship, transaction-reporting, and fraud-signal route names. The many identity-transfer and MFA paths found in the bundles belong at least partly to third-party identity-provider libraries; their names alone are not evidence that DGPredict hosts or exposes them.
- The production application and sportsbook remain reachable without Content-Security-Policy or HSTS, and TLS 1.0/1.1 negotiation succeeded in the scanner. These are confirmed configuration weaknesses, not direct asset-drain paths.

### P0 candidate — client-side key material requires source-side review

The static scanner found several distinct 64-hex private-key-shaped values in public application/sportsbook assets and one PEM private-key-shaped block. It also detected one provider-key-shaped value in the application and one Google-key-shaped value in the sportsbook.

**Status: unconfirmed candidate, not a validated secret.** Browser bundles frequently contain cryptographic library constants, test fixtures, and certificates that can look like key material. To avoid using any key, this review did not derive addresses, check balances, authenticate to providers, or probe candidate credentials. The scanner's pattern filters reduce noise but cannot establish ownership or activity.

**Required owner action:** use the source repository and build provenance to map each candidate to the dependency/module that introduced it. If any is an application-controlled private key, PEM signing key, provider key, or production test fixture, rotate/revoke it immediately and rebuild. If all are library fixtures/constants, record the proof and tune the scanner suppression so future reports stay actionable.

### High signals requiring code review, not exploitation

- Several public bundle files contain `postMessage` listeners for which the static scan did not detect an `event.origin` comparison. The detector is intentionally shallow and can flag dependency code, so this is not a confirmed cross-origin takeover. Trace each handler and require an explicit origin allowlist before acting on message data.
- Wallet libraries expose primitives such as arbitrary digest signing, token enumeration, and multi-transaction signing. Those APIs are common in Web3 dependencies and are not vulnerabilities by themselves. The application must prove that every signing request is user-initiated, displays the real chain/target/value, and never signs an opaque transaction or unlimited approval.
- The sportsbook bundle contains one statistical obfuscation signal. This is a supply-chain review lead, not proof of compromise; compare its asset hash and source map/build manifest with the approved release.

### Public deployment inventory rechecked

The production domains, an Amplify deployment, and five Railway deployment hostnames were reachable. The Railway hosts redirect to terminal paths; the Amplify host redirects to sportsbook. This confirms public exposure but no administrative access or secret data was requested. Preview environments should still be restricted or deleted unless they are intentional, patched, and isolated from production secrets.

### Updated priority order

1. **P0 confirmed:** remove and rotate the relayer and paymaster material exposed by the two unauthenticated routes.
2. **P0 candidate:** perform an immediate source/build-provenance review of the public private-key-shaped and PEM-shaped bundle values; rotate anything application-controlled.
3. **P1 controlled validation:** use two owner-created test users/wallets to verify user activity, positions, trades, values, and redemption authorization.
4. **P1 code review:** trace every `postMessage` handler and every wallet-signing call; enforce origin validation and explicit transaction intent.
5. **P1 operations:** close or authenticate all non-production deployment hosts, disable legacy TLS, and deploy CSP/HSTS.
