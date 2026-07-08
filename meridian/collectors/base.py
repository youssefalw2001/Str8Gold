"""Collector protocol.

A Collector inspects one Node and returns a list of new Nodes + Edges to
add to the graph. Every collector declares which NodeTypes it accepts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

import aiohttp

from meridian.cache import Cache
from meridian.node import Edge, Node, NodeType


@dataclass
class CollectorResult:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)


class Collector(Protocol):
    name: str
    accepts: set[NodeType]
    concurrency: int  # per-collector concurrency ceiling

    async def collect(
        self,
        node: Node,
        session: aiohttp.ClientSession,
        cache: Cache,
    ) -> CollectorResult: ...
