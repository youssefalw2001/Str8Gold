"""Live provider probes — confirm a leaked API key is actually valid.

Each probe sends a single low-cost read request to the provider using the
candidate key. A 200 with a real response body confirms the key is active.
Anything else demotes the finding back to pattern-only.
"""
from __future__ import annotations

import aiohttp


async def _post_json(
    s: aiohttp.ClientSession, url: str, payload: dict,
    headers: dict | None = None,
) -> tuple[int, str]:
    try:
        async with s.post(url, json=payload, headers=headers) as resp:
            body = await resp.text()
            return resp.status, body[:800]
    except Exception:
        return -1, ""


async def _get(
    s: aiohttp.ClientSession, url: str, headers: dict | None = None,
) -> tuple[int, str]:
    try:
        async with s.get(url, headers=headers) as resp:
            body = await resp.text()
            return resp.status, body[:800]
    except Exception:
        return -1, ""


async def probe_helius(s, key: str) -> tuple[bool, str]:
    # Use getAsset (DAS endpoint) — this actually validates the API key.
    # getHealth is unauthenticated and returns "ok" to anyone, so it
    # silently promoted every fake Helius-shaped key to api_confirmed.
    # Invalid key returns {"error":{"code":-32401,"message":"Invalid API key"}}.
    url = f"https://mainnet.helius-rpc.com/?api-key={key}"
    status, body = await _post_json(s, url, {
        "jsonrpc": "2.0", "id": 1, "method": "getAsset",
        "params": {"id": "F9Lw3ki3hJ7PF9HQXsBzoY8GyE6sPoEZZdXJBsTTD2rk"},
    })
    if status == 200 and '"error"' not in body:
        return True, body[:200]
    return False, f"HTTP {status} :: {body[:200]}"


async def probe_alchemy(s, key: str) -> tuple[bool, str]:
    url = f"https://eth-mainnet.g.alchemy.com/v2/{key}"
    status, body = await _post_json(s, url, {
        "jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": [],
    })
    if status == 200 and '"result"' in body:
        return True, body[:200]
    return False, f"HTTP {status} :: {body[:200]}"


async def probe_infura(s, key: str) -> tuple[bool, str]:
    url = f"https://mainnet.infura.io/v3/{key}"
    status, body = await _post_json(s, url, {
        "jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": [],
    })
    if status == 200 and '"result"' in body:
        return True, body[:200]
    return False, f"HTTP {status} :: {body[:200]}"


async def probe_quicknode(s, endpoint: str) -> tuple[bool, str]:
    # QuickNode auth lives in the URL path — a bad token 401s at the
    # HTTP layer. But status-only was too weak: if the host ever serves
    # a 200 with an error body, we'd promote garbage. Require a real
    # RPC result payload before confirming.
    if not endpoint.startswith("http"):
        return False, "not a full endpoint URL"
    status, body = await _post_json(s, endpoint.rstrip("/"), {
        "jsonrpc": "2.0", "id": 1, "method": "getBlockHeight", "params": [],
    })
    if status == 200 and '"result"' in body and '"error"' not in body:
        return True, body[:200]
    return False, f"HTTP {status} :: {body[:200]}"


async def probe_moralis(s, key: str) -> tuple[bool, str]:
    url = "https://deep-index.moralis.io/api/v2.2/block/1?chain=eth"
    status, body = await _get(s, url, headers={
        "X-API-Key": key, "accept": "application/json",
    })
    if status == 200:
        return True, body[:200]
    return False, f"HTTP {status} :: {body[:200]}"


async def probe_etherscan(s, key: str) -> tuple[bool, str]:
    url = f"https://api.etherscan.io/api?module=stats&action=ethsupply&apikey={key}"
    status, body = await _get(s, url)
    if status == 200 and '"status":"1"' in body:
        return True, body[:200]
    return False, f"HTTP {status} :: {body[:200]}"


PROBES = {
    "apikey:helius": probe_helius,
    "apikey:alchemy": probe_alchemy,
    "apikey:infura": probe_infura,
    "apikey:quicknode": probe_quicknode,
    "apikey:moralis": probe_moralis,
    "apikey:etherscan": probe_etherscan,
}
