"""EVM collector — Etherscan v2 unified API across 10 chains.

Etherscan v2 endpoint: https://api.etherscan.io/v2/api
Chain multiplexing via ?chainid=<id>:
    1     = Ethereum
    56    = BSC
    137   = Polygon
    42161 = Arbitrum
    10    = Optimism
    8453  = Base
    43114 = Avalanche
    250   = Fantom
    59144 = Linea
    534352= Scroll

For a WALLET_EVM or CONTRACT_EVM node:
  1. Determine if it's a contract (getCode != 0x)
  2. Pull the deployer (getcontractcreation)
  3. Pull the last N transactions (txlist) — first tx = funding source
  4. For each internal / external counterparty, add a wallet node with
     a SENDS_TO / FUNDED_BY edge
  5. For deployers, add a DEPLOYED_BY edge

Requires an Etherscan API key via env METEA_ETHERSCAN_KEY or config.
Works without one at reduced rate (5 requests/second unauth).
"""
from __future__ import annotations

import asyncio
import os
from typing import Any

import aiohttp

from meridian.cache import Cache
from meridian.collectors.base import CollectorResult
from meridian.node import Edge, EdgeType, Node, NodeType


CHAINS: dict[str, dict[str, Any]] = {
    "eth":       {"id": 1,      "name": "ethereum"},
    "bsc":       {"id": 56,     "name": "bsc"},
    "polygon":   {"id": 137,    "name": "polygon"},
    "arbitrum":  {"id": 42161,  "name": "arbitrum"},
    "optimism":  {"id": 10,     "name": "optimism"},
    "base":      {"id": 8453,   "name": "base"},
    "avalanche": {"id": 43114,  "name": "avalanche"},
    "fantom":    {"id": 250,    "name": "fantom"},
    "linea":     {"id": 59144,  "name": "linea"},
    "scroll":    {"id": 534352, "name": "scroll"},
}

ETHERSCAN_V2 = "https://api.etherscan.io/v2/api"
TX_PULL_LIMIT = 50
FUNDING_HOPS = 2


class EVMCollector:
    name = "evm"
    accepts = {NodeType.WALLET_EVM, NodeType.CONTRACT_EVM}
    concurrency = 5

    def __init__(self, api_key: str | None = None,
                 chains: list[str] | None = None) -> None:
        self.api_key = api_key or os.environ.get("METEA_ETHERSCAN_KEY", "")
        self.chains = chains or ["eth"]  # scan only requested chains by default

    async def collect(
        self,
        node: Node,
        session: aiohttp.ClientSession,
        cache: Cache,
    ) -> CollectorResult:
        out = CollectorResult()
        addr = node.key
        chain = node.attrs.get("chain") or "eth"
        chains_to_try = [chain] if chain in self.chains else self.chains

        for ch in chains_to_try:
            chain_id = CHAINS[ch]["id"]

            # 1. Is it a contract?
            code = await self._call(session, cache, ch, {
                "module": "proxy", "action": "eth_getCode", "address": addr,
                "tag": "latest",
            })
            is_contract = bool(code and code != "0x")

            if is_contract and node.type != NodeType.CONTRACT_EVM:
                # Promote wallet -> contract on this chain
                promoted = Node(
                    NodeType.CONTRACT_EVM, addr,
                    attrs={"chain": ch, "codesize": len(code or "") // 2 - 1},
                    sources={self.name},
                )
                out.nodes.append(promoted)
                node = promoted  # continue enrichment against contract identity

            node.attrs.setdefault("chains", []).append(ch) \
                if ch not in node.attrs.get("chains", []) else None

            # 2. Deployer lookup for contracts
            if is_contract:
                dep = await self._call(session, cache, ch, {
                    "module": "contract", "action": "getcontractcreation",
                    "contractaddresses": addr,
                })
                if dep and isinstance(dep, list) and dep:
                    creator = (dep[0] or {}).get("contractCreator", "")
                    tx_hash = (dep[0] or {}).get("txHash", "")
                    if creator:
                        creator_node = Node(
                            NodeType.WALLET_EVM, creator.lower(),
                            attrs={"chain": ch, "role": "deployer"},
                            sources={self.name},
                        )
                        out.nodes.append(creator_node)
                        out.edges.append(Edge(
                            node.id, creator_node.id, EdgeType.DEPLOYED_BY,
                            attrs={"tx": tx_hash, "chain": ch},
                            source=self.name, confidence=0.95,
                        ))

            # 3. Transaction history — first tx is the funding source
            txs = await self._call(session, cache, ch, {
                "module": "account", "action": "txlist", "address": addr,
                "startblock": 0, "endblock": 99999999,
                "sort": "asc", "page": 1, "offset": TX_PULL_LIMIT,
            })
            if isinstance(txs, list) and txs:
                first = txs[0]
                funder = (first.get("from") or "").lower()
                if funder and funder != addr.lower():
                    funder_node = Node(
                        NodeType.WALLET_EVM, funder,
                        attrs={"chain": ch, "role": "funding_source"},
                        sources={self.name},
                    )
                    out.nodes.append(funder_node)
                    out.edges.append(Edge(
                        node.id, funder_node.id, EdgeType.FUNDED_BY,
                        attrs={"tx": first.get("hash"),
                               "value_wei": first.get("value"),
                               "chain": ch,
                               "block": first.get("blockNumber")},
                        source=self.name, confidence=0.9,
                    ))
                # Counterparty fan-out — capped
                seen: set[str] = set()
                for tx in txs[:20]:
                    for side in ("from", "to"):
                        cp = (tx.get(side) or "").lower()
                        if cp and cp != addr.lower() and cp not in seen:
                            seen.add(cp)
                cp_nodes = [
                    Node(NodeType.WALLET_EVM, cp, attrs={"chain": ch},
                         sources={self.name})
                    for cp in list(seen)[:15]
                ]
                out.nodes.extend(cp_nodes)
                for cp in cp_nodes:
                    out.edges.append(Edge(
                        node.id, cp.id, EdgeType.SENDS_TO,
                        attrs={"chain": ch}, source=self.name, confidence=0.6,
                    ))
        return out

    # -------------------------------------------------------------- HTTP
    async def _call(
        self, session: aiohttp.ClientSession, cache: Cache,
        chain_key: str, params: dict[str, Any],
    ) -> Any:
        chain_id = CHAINS[chain_key]["id"]
        q = dict(params)
        q["chainid"] = chain_id
        if self.api_key:
            q["apikey"] = self.api_key
        cache_key = f"{chain_id}:" + "&".join(
            f"{k}={v}" for k, v in sorted(q.items()) if k != "apikey"
        )
        return await cache.get_or_fetch(
            self.name, cache_key,
            lambda: self._raw_call(session, q),
            ttl=6 * 3600,
        )

    async def _raw_call(
        self, session: aiohttp.ClientSession, params: dict[str, Any]
    ) -> Any:
        try:
            async with session.get(
                ETHERSCAN_V2, params=params,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as r:
                if r.status != 200:
                    return None
                data = await r.json(content_type=None)
                if isinstance(data, dict):
                    return data.get("result")
                return data
        except Exception:
            return None
