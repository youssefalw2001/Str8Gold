"""CampaignGraph — node+edge store with identity-merged nodes.

Not a full-blown graph DB. In-memory dict-of-dicts with:
- Node upsert by NodeKey (merges attrs, unions sources)
- Edge dedupe by (src, dst, type)
- Serialization to dict for JSON / Cypher / Mermaid emitters
- Neighborhood queries for expansion
- Connected-component partition for campaign clustering
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Iterator

from meridian.node import Edge, Node, NodeKey, NodeType


class CampaignGraph:
    def __init__(self) -> None:
        self._nodes: dict[NodeKey, Node] = {}
        self._edges: dict[tuple, Edge] = {}
        # adjacency: node_key -> set of node_keys (undirected view for traversal)
        self._adj: dict[NodeKey, set[NodeKey]] = defaultdict(set)
        # outgoing: for directed queries
        self._out: dict[NodeKey, set[tuple]] = defaultdict(set)

    # ---- upsert -----------------------------------------------------------
    def add_node(self, node: Node) -> Node:
        key = node.id
        if key in self._nodes:
            self._nodes[key].merge(node)
            return self._nodes[key]
        self._nodes[key] = node
        return node

    def add_edge(self, edge: Edge) -> Edge:
        eid = edge.id
        if eid in self._edges:
            existing = self._edges[eid]
            existing.confidence = max(existing.confidence, edge.confidence)
            existing.attrs.update({k: v for k, v in edge.attrs.items()
                                    if k not in existing.attrs})
            return existing
        self._edges[eid] = edge
        self._adj[edge.src].add(edge.dst)
        self._adj[edge.dst].add(edge.src)
        self._out[edge.src].add(eid)
        return edge

    def upsert(self, node: Node) -> Node:
        return self.add_node(node)

    # ---- read -------------------------------------------------------------
    def has_node(self, key: NodeKey) -> bool:
        return key in self._nodes

    def get_node(self, key: NodeKey) -> Node | None:
        return self._nodes.get(key)

    def nodes(self) -> Iterator[Node]:
        return iter(self._nodes.values())

    def edges(self) -> Iterator[Edge]:
        return iter(self._edges.values())

    def nodes_of_type(self, node_type: NodeType) -> Iterator[Node]:
        return (n for n in self._nodes.values() if n.type == node_type)

    def neighbors(self, key: NodeKey) -> set[NodeKey]:
        return set(self._adj.get(key, ()))

    def __len__(self) -> int:
        return len(self._nodes)

    def edge_count(self) -> int:
        return len(self._edges)

    # ---- components -------------------------------------------------------
    def connected_components(self) -> list[set[NodeKey]]:
        """Undirected connected components. Each component is a candidate campaign."""
        seen: set[NodeKey] = set()
        components: list[set[NodeKey]] = []
        for start in self._nodes.keys():
            if start in seen:
                continue
            stack = [start]
            comp: set[NodeKey] = set()
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                comp.add(cur)
                stack.extend(self._adj.get(cur, ()))
            components.append(comp)
        components.sort(key=len, reverse=True)
        return components

    # ---- serialize --------------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "nodes": [
                {
                    "id": str(n.id),
                    "type": n.type.value,
                    "key": n.key,
                    "attrs": n.attrs,
                    "sources": sorted(n.sources),
                    "first_seen": n.first_seen,
                    "last_seen": n.last_seen,
                }
                for n in self._nodes.values()
            ],
            "edges": [
                {
                    "src": str(e.src),
                    "dst": str(e.dst),
                    "type": e.type.value,
                    "attrs": e.attrs,
                    "source": e.source,
                    "confidence": e.confidence,
                }
                for e in self._edges.values()
            ],
            "stats": {
                "node_count": len(self._nodes),
                "edge_count": len(self._edges),
                "node_type_counts": self._type_counts(),
                "components": len(self.connected_components()),
            },
        }

    def _type_counts(self) -> dict[str, int]:
        c: dict[str, int] = defaultdict(int)
        for n in self._nodes.values():
            c[n.type.value] += 1
        return dict(c)

    # ---- merge two graphs -------------------------------------------------
    def extend(self, other: "CampaignGraph") -> None:
        for n in other.nodes():
            self.add_node(n)
        for e in other.edges():
            self.add_edge(e)
