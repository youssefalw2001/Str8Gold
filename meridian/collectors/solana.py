"""Solana collector — JSON-RPC against a public endpoint.

For a WALLET_SOL / CONTRACT_SOL:
  - getAccountInfo — detects executable programs (contract) vs data
  - getSignaturesForAddress — pull recent signatures
  - Fetch first signature -> earliest tx -> identify funder
  - getBalance

Emits FUNDED_BY edges. Similar spirit to EVMCollector.
"""
from __future__ import annotations

import base64
import os
from typing import Any

import aiohttp

from meridian.cache import Cache
from meridian.collectors.base import CollectorResult
from meridian.node import Edge, EdgeType, Node, NodeType

DEFAULT_RPC = "https://api.mainnet-beta.solana.com"
SIG_PULL_LIMIT = 25


class SolanaCollector:
    name = "solana"
    accepts = {NodeType.WALLET_SOL, NodeType.CONTRACT_SOL}
    concurrency = 4

    def __init__(self, rpc_url: str | None = None) -> None:
        self.rpc_url = rpc_url or os.environ.get("METEA_SOLANA_RPC", DEFAULT_RPC)

    async def collect(
        self,
        node: Node,
        session: aiohttp.ClientSession,
        cache: Cache,
    ) -> CollectorResult:
        out = CollectorResult()
        addr = node.key

        info = await self._rpc(session, cache, "getAccountInfo", [
            addr, {"encoding": "base64"}
        ])
        value = ((info or {}).get("value") if isinstance(info, dict) else None)
        if value:
            executable = bool(value.get("executable"))
            owner = value.get("owner")
            lamports = value.get("lamports", 0)
            node.attrs.update({
                "sol_owner": owner,
                "sol_lamports": lamports,
                "sol_executable": executable,
            })
            if executable and node.type != NodeType.CONTRACT_SOL:
                promoted = Node(NodeType.CONTRACT_SOL, addr,
                                 attrs=dict(node.attrs), sources={self.name})
                out.nodes.append(promoted)
                node = promoted

        # Signatures — oldest fetched via `before` iteration
        sigs = await self._rpc(session, cache, "getSignaturesForAddress", [
            addr, {"limit": SIG_PULL_LIMIT},
        ])
        if isinstance(sigs, list) and sigs:
            oldest = sigs[-1]
            first_sig = oldest.get("signature") if oldest else None
            if first_sig:
                # Pull that transaction to find the funder (first signer that isn't `addr`)
                tx = await self._rpc(session, cache, "getTransaction", [
                    first_sig,
                    {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0},
                ])
                funder = self._identify_funder(tx, addr)
                if funder:
                    fn = Node(NodeType.WALLET_SOL, funder,
                               attrs={"role": "funding_source"},
                               sources={self.name})
                    out.nodes.append(fn)
                    out.edges.append(Edge(
                        node.id, fn.id, EdgeType.FUNDED_BY,
                        attrs={"tx": first_sig},
                        source=self.name, confidence=0.85,
                    ))
        return out

    def _identify_funder(self, tx: Any, self_addr: str) -> str | None:
        try:
            msg = ((tx or {}).get("transaction") or {}).get("message") or {}
            accounts = msg.get("accountKeys") or []
            for a in accounts:
                pk = a.get("pubkey") if isinstance(a, dict) else a
                signer = a.get("signer") if isinstance(a, dict) else False
                if signer and pk and pk != self_addr:
                    return pk
        except Exception:
            return None
        return None

    async def _rpc(
        self, session: aiohttp.ClientSession, cache: Cache,
        method: str, params: list[Any],
    ) -> Any:
        cache_key = f"{method}:{params}"
        return await cache.get_or_fetch(
            self.name, cache_key,
            lambda: self._raw_rpc(session, method, params),
            ttl=6 * 3600,
        )

    async def _raw_rpc(
        self, session: aiohttp.ClientSession, method: str, params: list[Any]
    ) -> Any:
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        try:
            async with session.post(
                self.rpc_url, json=payload,
                timeout=aiohttp.ClientTimeout(total=12),
            ) as r:
                if r.status != 200:
                    return None
                data = await r.json(content_type=None)
                return data.get("result") if isinstance(data, dict) else None
        except Exception:
            return None
