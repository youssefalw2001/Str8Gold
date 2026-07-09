# hydra

HTTP cache poisoning, request smuggling, and desync audit framework.

## Attack surfaces

1. **Unkeyed header cache poisoning** — probes the canonical catalog of hop-by-hop / infrastructure headers (`X-Forwarded-Host`, `X-Original-URL`, `Forwarded`, `X-Backend-Server`, ~25 total) for reflection into cached responses. Confirmation via a clean re-fetch that must return the injected value.
2. **Parameter cloaking / HTTP parameter pollution** — duplicate params (start/end position matters), array notation, null-byte / semicolon / tab / newline splitting, case-toggle key confusion, null-byte in key.
3. **Request smuggling** — CL.TE, TE.CL, TE.TE variants including obfuscated `Transfer-Encoding` values (leading tab, duplicate header with mangled value). Detection is timing-based via raw socket, non-destructive: no smuggled payload is aimed at anyone else's request.
4. **HTTP/2 → HTTP/1.1 downgrade smuggling** — injects raw CR/LF (and bare LF, bare CR variants) into the H2 `:path` pseudo-header. If the target's downgrader emits the sequence unchanged into H1, the injected header echoes back — CRITICAL.
5. **Web cache deception** — probes paths like `/api/me`, `/account`, `/settings` with static-looking suffixes (`/foo.css`, `/foo.js`, `;.css`, `%2f.css`) to catch endpoints where the framework strips extensions to route while the CDN caches by extension.
6. **Cacheable endpoint discovery** — same-origin shallow crawl + CDN fingerprint (Cloudflare, Fastly, Akamai, CloudFront, Varnish, Vercel, Netlify, Sucuri) and per-endpoint cacheability classification.

## Usage

```bash
# Full run
hydra --url https://target.example --json report.json --html report.html

# Skip destructive-looking modules (safe for scoped audits)
hydra --url https://target.example --skip-smuggle --skip-downgrade

# Verbose (see every probe)
hydra --url https://target.example -vv
```

## Non-destructive by design

Every probe uses a `?_cb=<random>` cache-buster on the URL it queries. This means:

- Poisoned entries are attempted only against a URL variant nobody else will visit.
- Confirmation of caching is done by re-fetching that same random URL, so we never leave a poisoned entry in the real user-facing cache path.
- Request-smuggling detection uses timing side-channels, not smuggled payloads.

## Findings model

Uses `commonkit.report.Finding` — every finding has: severity, module, title, evidence dict, `curl` reproduction, and remediation text. Consistent JSON/HTML export via `--json` and `--html`.

## Severity policy

- **CRITICAL** — confirmed cache poisoning (clean re-fetch returns the poisoned value), confirmed H2 downgrade CR/LF injection, cache deception with confirmed cacheability.
- **HIGH** — reflection detected but caching layer didn't retain (still exploitable if a caching tier is added), parameter cloaking with reflected marker, request smuggling detected via timing.
- **MEDIUM** — parameter parsing divergence (response shape differs) without direct reflection.
- **INFO** — CDN fingerprint, H2 not spoken, skipped modules.

## Notable payoff classes (documented bug-bounty ranges)

- Cache poisoning: $5,000–$50,000 (James Kettle, PortSwigger research)
- Request smuggling: $10,000–$100,000 (HTTP/2 desync class, 2023+)
- Cache deception: $2,000–$25,000 (Omer Gil, "Web Cache Deception Attack")
