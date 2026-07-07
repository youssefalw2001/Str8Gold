"""On-chain proof-of-life — Solana + EVM balance and activity checks."""
from __future__ import annotations

import asyncio
from typing import Any

import aiohttp

DEFAULT_SOL_RPC = "https://api.mainnet-beta.solana.com"
DEFAULT_ETH_RPC = "https://eth.llamarpc.com"


async def _rpc(
    s: aiohttp.ClientSession, endpoint: str, method: str, params: list[Any],
) -> dict | None:
    try:
        async with s.post(
            endpoint,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        ) as resp:
            if resp.status != 200:
                return None
            return await resp.json(content_type=None)
    except Exception:
        return None


async def solana_activity(
    s: aiohttp.ClientSession, address: str,
    endpoint: str = DEFAULT_SOL_RPC,
) -> dict[str, int]:
    """Return {'lamports': int, 'signatures': int (0 or 1)}."""
    bal_t = _rpc(s, endpoint, "getBalance", [address])
    sig_t = _rpc(s, endpoint, "getSignaturesForAddress", [address, {"limit": 1}])
    bal, sig = await asyncio.gather(bal_t, sig_t)
    out: dict[str, int] = {}
    if bal and isinstance(bal.get("result"), dict):
        out["lamports"] = bal["result"].get("value", 0)
    if sig and isinstance(sig.get("result"), list):
        out["signatures"] = 1 if sig["result"] else 0
    return out


async def evm_activity(
    s: aiohttp.ClientSession, address: str,
    endpoint: str = DEFAULT_ETH_RPC,
) -> dict[str, int]:
    """Return {'wei': int, 'nonce': int}."""
    bal_t = _rpc(s, endpoint, "eth_getBalance", [address, "latest"])
    nonce_t = _rpc(s, endpoint, "eth_getTransactionCount", [address, "latest"])
    bal, nonce = await asyncio.gather(bal_t, nonce_t)
    out: dict[str, int] = {}
    if bal and isinstance(bal.get("result"), str):
        try:
            out["wei"] = int(bal["result"], 16)
        except ValueError:
            pass
    if nonce and isinstance(nonce.get("result"), str):
        try:
            out["nonce"] = int(nonce["result"], 16)
        except ValueError:
            pass
    return out
