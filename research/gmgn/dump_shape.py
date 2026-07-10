"""Dump raw shape of gmgn API responses so we can parse them properly."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import aiohttp

BASE = "https://gmgn.ai"
HEADERS = {
    "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                     "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"),
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
    "Referer": f"{BASE}/",
}


async def main() -> None:
    raw = json.loads((Path(__file__).parent / "cookies.json").read_text())
    cookies = {c["name"]: c["value"] for c in raw}

    endpoints = [
        "/defi/quotation/v1/rank/sol/swaps/1h?orderby=swaps&direction=desc&limit=3",
        "/defi/quotation/v1/rank/sol/pump/1h?limit=3",
        "/defi/quotation/v1/pairs/sol/new_pairs/1h?limit=3",
    ]

    async with aiohttp.ClientSession(cookies=cookies, headers=HEADERS) as s:
        for path in endpoints:
            print("\n" + "=" * 76)
            print(path)
            print("=" * 76)
            async with s.get(f"{BASE}{path}",
                              timeout=aiohttp.ClientTimeout(total=20)) as r:
                print(f"status={r.status}")
                try:
                    d = await r.json()
                except Exception as e:
                    print(f"non-json: {e}")
                    print((await r.text())[:500])
                    continue
            # Top-level keys
            print(f"top-level keys: {list(d.keys())}")
            if "data" in d:
                sub = d["data"]
                if isinstance(sub, list):
                    print(f"data is LIST of {len(sub)} items")
                    if sub:
                        print(f"item[0] keys: {list(sub[0].keys())[:25]}")
                        print(f"item[0] sample: {json.dumps(sub[0], default=str)[:1500]}")
                elif isinstance(sub, dict):
                    print(f"data is DICT with keys: {list(sub.keys())}")
                    for k, v in sub.items():
                        if isinstance(v, list):
                            print(f"  data.{k} is LIST of {len(v)} items")
                            if v and isinstance(v[0], dict):
                                print(f"    keys: {list(v[0].keys())[:25]}")
                                print(f"    sample: "
                                        f"{json.dumps(v[0], default=str)[:1500]}")
                        elif isinstance(v, dict):
                            print(f"  data.{k} is DICT keys: {list(v.keys())[:15]}")
                        else:
                            print(f"  data.{k} = {str(v)[:120]}")


if __name__ == "__main__":
    asyncio.run(main())
