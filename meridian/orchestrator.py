"""Expansion orchestrator — depth+budget-limited BFS.

Frontier queue of Node identities. For each frontier node, dispatch to
every collector that accepts its NodeType. New nodes returned by each
collector are enqueued (up to depth cap). Concurrency is bounded per
collector so we respect rate limits.

Budget guarantees termination on adversarial inputs (wildcard cert
operators, spammy DNS, etc.).
"""
from __future__ import annotations

import asyncio
import logging
import ssl
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Iterable

import aiohttp

from meridian.cache import Cache
from meridian.collectors.base import Collector, CollectorResult
from meridian.graph import CampaignGraph
from meridian.node import Node, NodeKey, NodeType

log = logging.getLogger("meridian.orchestrator")


@dataclass
class ExpansionBudget:
    max_depth: int = 3
    max_nodes: int = 500
    max_time_seconds: float = 180.0
    per_collector_concurrency_override: dict[str, int] | None = None


class Orchestrator:
    def __init__(
        self,
        collectors: Iterable[Collector],
        cache: Cache | None = None,
        budget: ExpansionBudget | None = None,
        user_agent: str = "Meridian/1.0",
    ) -> None:
        self.collectors: list[Collector] = list(collectors)
        self.cache = cache or Cache()
        self.budget = budget or ExpansionBudget()
        self.user_agent = user_agent
        self._collector_semaphores: dict[str, asyncio.Semaphore] = {}
        self._stats: dict[str, int] = defaultdict(int)

    def _sem_for(self, c: Collector) -> asyncio.Semaphore:
        if c.name not in self._collector_semaphores:
            override = (self.budget.per_collector_concurrency_override or {}).get(c.name)
            self._collector_semaphores[c.name] = asyncio.Semaphore(
                override if override is not None else c.concurrency
            )
        return self._collector_semaphores[c.name]

    async def expand(
        self,
        seeds: list[Node],
        graph: CampaignGraph | None = None,
    ) -> CampaignGraph:
        # NB: don't use `graph or ...` — CampaignGraph defines __len__ and
        # an empty graph is falsy, which would clobber the caller's instance.
        if graph is None:
            graph = CampaignGraph()
        for seed in seeds:
            graph.add_node(seed)

        start = time.time()
        frontier: deque[tuple[NodeKey, int]] = deque(
            (n.id, 0) for n in seeds
        )
        visited: set[NodeKey] = set()

        # Loose SSL — we're auditing sites, not trusting them
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        connector = aiohttp.TCPConnector(
            limit=60, ttl_dns_cache=300, ssl=ctx, force_close=False,
        )
        headers = {"User-Agent": self.user_agent}
        async with aiohttp.ClientSession(connector=connector, headers=headers) as session:
            while frontier:
                elapsed = time.time() - start
                if elapsed > self.budget.max_time_seconds:
                    log.warning("time budget exhausted at %.1fs", elapsed)
                    self._stats["stopped_reason_time"] += 1
                    break
                if len(graph) >= self.budget.max_nodes:
                    log.warning("node budget exhausted at %d nodes", len(graph))
                    self._stats["stopped_reason_nodes"] += 1
                    break

                # Process one BFS layer in parallel
                layer_size = min(len(frontier), 24)
                layer: list[tuple[NodeKey, int]] = []
                for _ in range(layer_size):
                    layer.append(frontier.popleft())

                tasks = []
                for node_key, depth in layer:
                    if node_key in visited:
                        continue
                    visited.add(node_key)
                    node = graph.get_node(node_key)
                    if not node:
                        continue
                    if depth >= self.budget.max_depth:
                        continue
                    for c in self.collectors:
                        if node.type not in c.accepts:
                            continue
                        tasks.append(self._run_collector(c, node, session, graph, frontier, depth))
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)

        elapsed = time.time() - start
        log.info(
            "expansion complete: nodes=%d edges=%d elapsed=%.1fs",
            len(graph), graph.edge_count(), elapsed,
        )
        self._stats["duration_sec"] = int(elapsed)
        return graph

    async def _run_collector(
        self,
        collector: Collector,
        node: Node,
        session: aiohttp.ClientSession,
        graph: CampaignGraph,
        frontier: deque,
        depth: int,
    ) -> None:
        sem = self._sem_for(collector)
        async with sem:
            try:
                result: CollectorResult = await collector.collect(
                    node, session, self.cache
                )
            except Exception as e:
                log.debug("collector %s failed on %s: %s",
                          collector.name, node.id, e)
                self._stats[f"errors_{collector.name}"] += 1
                return

            self._stats[f"runs_{collector.name}"] += 1
            new_frontier: list[NodeKey] = []
            for n in result.nodes:
                existed = graph.has_node(n.id)
                merged = graph.add_node(n)
                if not existed:
                    new_frontier.append(merged.id)
            for e in result.edges:
                graph.add_edge(e)
            for nk in new_frontier:
                frontier.append((nk, depth + 1))

    @property
    def stats(self) -> dict[str, int]:
        return dict(self._stats)
