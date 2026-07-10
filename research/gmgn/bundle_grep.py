"""Surgical bundle grep — reconstructs the client-side call shape for the
MPC bind chain from the shipped JS bundles.

Reads the bundle URLs `static_recon.py` already identified, re-fetches them
unauthenticated, then for each target literal extracts a 300-char window
around every hit. Also enumerates every sibling `/account/mfa/txn/v1/*`
path so we see the full mint-verify-consume chain, not just one endpoint.

Zero authenticated requests. Same public-URL surface any browser fetches
on first load.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import re
import time
from pathlib import Path

import aiohttp

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("bundle-grep")

BASE = "https://gmgn.ai"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36")

# Literals we want the client-side context for
TARGET_LITERALS = [
    "verify_wallet_signature",
    "bind_wallet",
    "wc_init",
    "personal_sign",
    "eth_signTypedData",
    "sign_message",
    "mpc_",
    "generate_challenge",
    "verify_challenge",
    "prepare_bind",
    "create_bind_txn",
]

# Path prefixes we want to fully enumerate — every literal in the bundle
# matching these gets pulled out.
ENUMERATE_PREFIXES = [
    "/account/mfa/txn/v1/",
    "/account/",
    "/tapi/v1/router/",
    "/tapi/v1/trading_bot/",
    "/tapi/v1/swap",
    "/defi/quotation/v1/",
    "/rebate/",
]

WINDOW = 200


async def fetch_text(session: aiohttp.ClientSession, url: str) -> str | None:
    try:
        async with session.get(
            url, timeout=aiohttp.ClientTimeout(total=30),
        ) as r:
            if r.status != 200:
                return None
            return (await r.read()).decode("utf-8", errors="replace")
    except Exception as e:
        log.warning("fetch %s failed: %s", url, e)
        return None


def windows_around(body: str, literal: str, max_hits: int = 8) -> list[str]:
    """Return up to max_hits WINDOW-char snippets centered on each hit."""
    out = []
    start = 0
    while len(out) < max_hits:
        idx = body.find(literal, start)
        if idx == -1:
            break
        lo = max(0, idx - WINDOW)
        hi = min(len(body), idx + len(literal) + WINDOW)
        snippet = body[lo:hi]
        # Normalize — collapse long unbroken minified runs so it's readable
        snippet = re.sub(r"\s+", " ", snippet)
        out.append(snippet)
        start = idx + len(literal)
    return out


def enumerate_paths(body: str, prefix: str) -> list[str]:
    """Every quoted string literal in `body` starting with `prefix`."""
    hits = set()
    # Find literal boundaries: ", ', or `
    for m in re.finditer(
        r'["\'`](' + re.escape(prefix) + r'[a-zA-Z0-9_\-/\.]{0,140})["\'`]',
        body,
    ):
        hits.add(m.group(1))
    return sorted(hits)


async def main_async(recon_path: Path, out_path: Path) -> int:
    recon = json.loads(recon_path.read_text())
    bundles = [b["url"] for b in recon["shell_and_bundle"]["per_bundle"]]
    log.info("re-fetching %d bundles for surgical grep", len(bundles))

    headers = {"User-Agent": UA, "Accept": "*/*"}
    async with aiohttp.ClientSession(headers=headers) as session:
        # Fetch each bundle in parallel, cap at 8
        sem = asyncio.Semaphore(8)

        async def one(url: str) -> tuple[str, str | None]:
            async with sem:
                return url, await fetch_text(session, url)

        pairs = await asyncio.gather(*(one(u) for u in bundles))

    # Aggregate matches across all bundles
    per_literal: dict[str, list[dict]] = {L: [] for L in TARGET_LITERALS}
    per_prefix: dict[str, set] = {p: set() for p in ENUMERATE_PREFIXES}

    for url, body in pairs:
        if not body:
            continue
        for L in TARGET_LITERALS:
            snips = windows_around(body, L)
            if snips:
                per_literal[L].append({
                    "bundle": url,
                    "hit_count": body.count(L),
                    "windows": snips,
                })
        for p in ENUMERATE_PREFIXES:
            for path in enumerate_paths(body, p):
                per_prefix[p].add(path)

    result = {
        "generated_at": int(time.time()),
        "bundles_scanned": sum(1 for _, b in pairs if b),
        "per_literal": per_literal,
        "per_prefix": {p: sorted(v) for p, v in per_prefix.items()},
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    log.info("wrote %s (%d bytes)", out_path, out_path.stat().st_size)

    # Compact stdout report
    print()
    print("=" * 92)
    print(" BUNDLE GREP — CLIENT-SIDE CALL SITES ".center(92, "="))
    print("=" * 92)
    for prefix, paths in result["per_prefix"].items():
        if not paths:
            continue
        print(f"\n  {prefix}  ({len(paths)} literals):")
        for p in paths[:40]:
            print(f"     {p}")
        if len(paths) > 40:
            print(f"     ... (+{len(paths)-40} more)")
    print()
    print("=" * 92)
    print(" WINDOW SNIPPETS AROUND KEY LITERALS ".center(92, "="))
    print("=" * 92)
    for L, entries in result["per_literal"].items():
        if not entries:
            continue
        total = sum(e["hit_count"] for e in entries)
        print(f"\n  --- {L}  ({total} hits across {len(entries)} bundles) ---")
        # Print first 2 windows only in stdout — full set is in the JSON
        shown = 0
        for e in entries:
            for w in e["windows"]:
                if shown >= 4:
                    break
                print(f"    [{Path(e['bundle']).name}]")
                print(f"     … {w[:340]} …")
                shown += 1
            if shown >= 4:
                break
    print()
    print(f"full evidence: {out_path}")
    print("=" * 92)
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument(
        "--recon",
        type=Path,
        default=Path(__file__).parent / "recon_output" / "static_recon.json",
    )
    p.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).parent / "recon_output" / "bundle_grep.json",
    )
    args = p.parse_args()
    return asyncio.run(main_async(args.recon, args.out))


if __name__ == "__main__":
    raise SystemExit(main())
