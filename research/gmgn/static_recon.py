"""Unauthenticated static recon against gmgn.ai — maps public surface
WITHOUT sending the authenticated session token to the server.

Purpose:
  Before firing authenticated probes, know what's actually exposed. Every
  request in this file is one a signed-out browser could make. Nothing
  reveals the tester's identity beyond a generic UA. Nothing hits an
  auth-gated endpoint.

Collects:
  * /robots.txt, /sitemap.xml, /humans.txt
  * /.well-known/jwks.json                     (JWKS for ES256 → HS256 confusion)
  * /.well-known/openid-configuration          (OIDC discovery if any)
  * /.well-known/security.txt                  (disclosure contact)
  * Main HTML shell + linked JS bundle URLs from Next.js manifest
  * Bundle-side endpoint grep: every path literal in shipped JS matching
    /^\\/(tapi|xapi|defi|account|rebate)\\//. That's the API surface
    without ever hitting it.
  * bundle-side auth-related literals: 'Authorization', 'Bearer',
    'AuthType', 'txn_id', 'bind_wallet', 'wc_init', ...
  * Public-scoped API calls only:
      - /defi/quotation/v1/rank/{chain}/swaps/24h   (no auth needed)
      - /defi/quotation/v1/pairs/{chain}/new_pairs  (no auth needed)
    These are the same endpoints the attacker WOULD use for target
    enumeration — captured passively to prove the discovery surface
    exists, without picking a target from the results.

Usage:
  python research/gmgn/static_recon.py [--out DIR]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urljoin, urlparse

import aiohttp

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("gmgn-static-recon")

BASE = "https://gmgn.ai"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36")
HEADERS = {
    "User-Agent": UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "DNT": "1",
    "Upgrade-Insecure-Requests": "1",
}

WELL_KNOWN_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/humans.txt",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/.well-known/oauth-authorization-server",
    "/favicon.ico",
    "/apple-touch-icon.png",
    "/manifest.json",
]

# Path shapes considered API surface — matched inside bundled JS strings.
API_PREFIXES = (
    "/tapi/", "/xapi/", "/defi/", "/account/", "/rebate/",
    "/quotation/", "/backend/", "/api/",
)

# Auth-related literal names we care about spotting in the bundle
AUTH_LITERALS = [
    "Authorization", "Bearer", "AuthType", "access_token", "refresh_token",
    "txn_id", "bind_wallet", "wc_init", "walletConnect", "mpc_",
    "sign_message", "personal_sign", "eth_signTypedData",
    "father_id", "invite_code", "referral_code", "fingerprint",
    "bot_bsc_address", "bot_sol_address", "bot_eth_address",
]


async def fetch(session: aiohttp.ClientSession, url: str, timeout: int = 15) -> dict:
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout),
                                 allow_redirects=True) as r:
            body = await r.read()
            return {
                "url": url, "status": r.status,
                "content_type": r.headers.get("Content-Type", ""),
                "length": len(body),
                "final_url": str(r.url),
                "body_text": body[:2_000_000].decode("utf-8", errors="replace"),
                "server": r.headers.get("Server"),
                "cf_ray": r.headers.get("cf-ray"),
                "cache_status": r.headers.get("Cf-Cache-Status") or r.headers.get("X-Cache"),
                "security_headers": {
                    "csp": r.headers.get("Content-Security-Policy"),
                    "hsts": r.headers.get("Strict-Transport-Security"),
                    "x_frame_options": r.headers.get("X-Frame-Options"),
                    "referrer_policy": r.headers.get("Referrer-Policy"),
                    "permissions_policy": r.headers.get("Permissions-Policy"),
                    "coop": r.headers.get("Cross-Origin-Opener-Policy"),
                    "corp": r.headers.get("Cross-Origin-Resource-Policy"),
                },
            }
    except Exception as e:
        return {"url": url, "error": type(e).__name__, "detail": str(e)[:200]}


def extract_bundle_urls(html: str) -> list[str]:
    """Pull JS bundle URLs from a Next.js-shaped HTML shell."""
    urls = set()
    for m in re.finditer(r'(?:src|href)="([^"]+\.(?:js|json|map))"', html):
        u = m.group(1)
        if u.startswith("/"):
            u = urljoin(BASE, u)
        urls.add(u)
    # Also pull _next/static references
    for m in re.finditer(r'"(/_next/static/[^"]+)"', html):
        urls.add(urljoin(BASE, m.group(1)))
    return sorted(urls)


def extract_api_paths(js_body: str) -> Counter:
    """Grep the JS bundle for API path literals."""
    hits = Counter()
    # Quoted string that starts with one of the prefixes and looks pathy
    pattern = re.compile(
        r'["\'`]('
        + "|".join(re.escape(p) for p in API_PREFIXES)
        + r')[a-zA-Z0-9_\-/\.\{\}]{1,120}["\'`]'
    )
    for m in pattern.finditer(js_body):
        # Reconstruct the whole path — the regex captures only prefix; use
        # a second, wider match to grab the whole literal.
        start = m.start()
        # Walk backwards to the opening quote of the literal
        quote = js_body[start]
        end = js_body.find(quote, start + 1)
        if end == -1 or end - start > 250:
            continue
        path = js_body[start + 1:end]
        # sanity: strictly path-shaped, no spaces
        if " " in path or "\n" in path:
            continue
        hits[path] += 1
    return hits


def extract_auth_hits(js_body: str) -> dict[str, int]:
    hits = {}
    for lit in AUTH_LITERALS:
        n = js_body.count(lit)
        if n:
            hits[lit] = n
    return hits


async def phase_well_known(session: aiohttp.ClientSession) -> dict:
    log.info("[phase 1] well-known + robots + sitemap")
    results = {}
    for p in WELL_KNOWN_PATHS:
        r = await fetch(session, BASE + p)
        results[p] = {
            "status": r.get("status"),
            "content_type": r.get("content_type"),
            "length": r.get("length"),
            "excerpt": (r.get("body_text") or "")[:600],
            "error": r.get("error"),
        }
        await asyncio.sleep(0.3)
    return results


async def phase_shell_and_bundle(session: aiohttp.ClientSession) -> dict:
    log.info("[phase 2] index.html shell + linked bundles")
    root = await fetch(session, BASE + "/")
    html = root.get("body_text", "")
    bundles = extract_bundle_urls(html)[:40]  # cap
    log.info("  found %d bundle candidates", len(bundles))
    bundle_data = []
    for bu in bundles:
        b = await fetch(session, bu)
        if b.get("status") != 200:
            continue
        body = b.get("body_text", "")
        bundle_data.append({
            "url": bu,
            "size": b.get("length"),
            "api_paths": dict(extract_api_paths(body).most_common(50)),
            "auth_literal_hits": extract_auth_hits(body),
        })
        await asyncio.sleep(0.3)
    # Aggregate
    all_api = Counter()
    all_auth = defaultdict(int)
    for b in bundle_data:
        for p, n in b["api_paths"].items():
            all_api[p] += n
        for k, n in b["auth_literal_hits"].items():
            all_auth[k] += n
    return {
        "shell_status": root.get("status"),
        "shell_length": root.get("length"),
        "shell_security_headers": root.get("security_headers"),
        "bundles_scanned": len(bundle_data),
        "aggregated_api_paths": dict(all_api.most_common(200)),
        "aggregated_auth_literals": dict(all_auth),
        "per_bundle": bundle_data,
    }


async def phase_public_apis(session: aiohttp.ClientSession) -> dict:
    """Public (no-auth) APIs — captured passively without picking a target."""
    log.info("[phase 3] passive public API surface")
    probes = [
        "/defi/quotation/v1/rank/sol/swaps/1h?orderby=swaps&direction=desc&limit=1",
        "/defi/quotation/v1/rank/bsc/swaps/1h?orderby=swaps&direction=desc&limit=1",
        "/defi/quotation/v1/pairs/sol/new_pairs/1h?limit=1",
    ]
    out = {}
    for p in probes:
        r = await fetch(session, BASE + p)
        # Capture shape only, not contents — we don't want any specific
        # third-party wallet address landing in this file.
        try:
            body = json.loads(r.get("body_text", "{}"))
        except Exception:
            body = {}
        shape = _shape_of(body)
        out[p] = {
            "status": r.get("status"),
            "content_type": r.get("content_type"),
            "top_level_keys": list(body.keys()) if isinstance(body, dict) else None,
            "response_shape": shape,
        }
        await asyncio.sleep(0.4)
    return out


def _shape_of(obj, depth=0):
    """Recursive type-shape summary — never returns actual values, just
    the schema. Prevents third-party wallet addresses from being captured
    into the evidence file even accidentally."""
    if depth > 4:
        return "..."
    if isinstance(obj, dict):
        return {k: _shape_of(v, depth + 1) for k, v in list(obj.items())[:12]}
    if isinstance(obj, list):
        if not obj:
            return []
        return [_shape_of(obj[0], depth + 1), f"...(n={len(obj)})"]
    return type(obj).__name__


async def main_async(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    async with aiohttp.ClientSession(headers=HEADERS) as session:
        results = {
            "generated_at": int(time.time()),
            "base_url": BASE,
            "note": ("Unauthenticated static recon. No Authorization header "
                     "sent on any request. Wallet addresses from public "
                     "endpoints are NOT captured — only response shape."),
            "well_known": await phase_well_known(session),
            "shell_and_bundle": await phase_shell_and_bundle(session),
            "public_apis": await phase_public_apis(session),
        }

    out_path = out_dir / "static_recon.json"
    out_path.write_text(json.dumps(results, indent=2, default=str))
    log.info("wrote %s (%d bytes)", out_path, out_path.stat().st_size)

    # Print a compact summary
    print("\n" + "=" * 76)
    print(" STATIC RECON SUMMARY ".center(76, "="))
    print("=" * 76)
    wk = results["well_known"]
    for p in WELL_KNOWN_PATHS:
        s = wk.get(p, {})
        print(f"  {p:<40} {str(s.get('status')):>4}   {s.get('content_type', ''):<40}")
    print()
    shell = results["shell_and_bundle"]
    print(f"  shell status:       {shell['shell_status']}")
    print(f"  shell size:         {shell['shell_length']} bytes")
    print(f"  bundles scanned:    {shell['bundles_scanned']}")
    print()
    print(f"  --- top 20 API paths grepped from JS bundle ---")
    for path, n in list(shell["aggregated_api_paths"].items())[:20]:
        print(f"    {n:>4}   {path}")
    print()
    print(f"  --- auth-related literal hits in bundle ---")
    for lit, n in sorted(shell["aggregated_auth_literals"].items(),
                          key=lambda kv: -kv[1]):
        print(f"    {n:>4}   {lit}")
    print()
    print(f"  --- security headers ---")
    sh = shell["shell_security_headers"] or {}
    for k, v in sh.items():
        v_s = (v or "")[:60]
        print(f"    {k:<20} {v_s}")
    print()
    print(f"  results file: {out_path}")
    print("=" * 76)
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path,
                    default=Path(__file__).parent / "recon_output")
    args = p.parse_args()
    return asyncio.run(main_async(args.out))


if __name__ == "__main__":
    raise SystemExit(main())
