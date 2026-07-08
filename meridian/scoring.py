"""Campaign scoring — connected-component partition + attribution.

After expansion + similarity, every connected component in the graph is
a candidate campaign. Each component gets:

  - A synthetic CAMPAIGN node
  - Component-wide BELONGS_TO edges from every member back to the campaign
  - A score in [0.0, 1.0] based on:
      * size (larger = more infrastructure sharing = more confident)
      * type diversity (real campaigns have domains + JS + wallets)
      * on-chain footprint (deployed contracts increase confidence)
      * cross-surface merges (same identity found via >=2 collectors)
  - A tentative label:
      * "drainer_operator" if wallets + JS bundles + shared registrant
      * "phishing_cluster" if domains-only + shared registrant
      * "infra_reuse" if only cert/NS overlap
      * "unclustered" otherwise
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from meridian.graph import CampaignGraph
from meridian.node import Edge, EdgeType, Node, NodeType


@dataclass
class CampaignScore:
    campaign_id: str
    size: int
    type_diversity: int
    score: float
    label: str
    members: list[str]


def score_and_label(graph: CampaignGraph) -> list[CampaignScore]:
    components = graph.connected_components()
    results: list[CampaignScore] = []

    for i, comp in enumerate(components):
        if len(comp) < 2:
            continue

        types = Counter()
        source_counter: Counter = Counter()
        for key in comp:
            n = graph.get_node(key)
            if not n:
                continue
            types[n.type] += 1
            for s in n.sources:
                source_counter[s] += 1

        size = len(comp)
        type_diversity = len(types)
        cross_surface = sum(1 for _, c in source_counter.items() if c >= 2)

        # Score: 0..1
        size_norm = min(size / 50.0, 1.0)
        div_norm = min(type_diversity / 6.0, 1.0)
        cross_norm = min(cross_surface / 4.0, 1.0)
        onchain_bonus = 0.15 if (
            types.get(NodeType.CONTRACT_EVM, 0) or types.get(NodeType.CONTRACT_SOL, 0)
        ) else 0.0
        js_bonus = 0.1 if types.get(NodeType.JS_BUNDLE, 0) >= 2 else 0.0

        raw = 0.4 * size_norm + 0.3 * div_norm + 0.15 * cross_norm + onchain_bonus + js_bonus
        score = min(raw, 1.0)

        label = _label(types)
        cid = f"campaign::{i:03d}::{label}"

        # Materialize a CAMPAIGN node + BELONGS_TO edges
        campaign = Node(
            NodeType.CAMPAIGN, cid,
            attrs={
                "size": size,
                "score": score,
                "label": label,
                "type_counts": {t.value: c for t, c in types.items()},
                "cross_surface_confirmations": cross_surface,
            },
            sources={"scoring"},
        )
        graph.add_node(campaign)
        for key in comp:
            graph.add_edge(Edge(
                key, campaign.id, EdgeType.BELONGS_TO,
                source="scoring", confidence=score,
            ))

        results.append(CampaignScore(
            campaign_id=cid,
            size=size,
            type_diversity=type_diversity,
            score=score,
            label=label,
            members=sorted(str(k) for k in comp),
        ))

    results.sort(key=lambda c: c.score, reverse=True)
    return results


def _label(types: Counter) -> str:
    has_wallet = types.get(NodeType.WALLET_EVM, 0) + types.get(NodeType.WALLET_SOL, 0) > 0
    has_contract = types.get(NodeType.CONTRACT_EVM, 0) + types.get(NodeType.CONTRACT_SOL, 0) > 0
    has_js = types.get(NodeType.JS_BUNDLE, 0) > 0
    has_reg = types.get(NodeType.WHOIS_REGISTRANT, 0) > 0
    has_dom = types.get(NodeType.DOMAIN, 0) > 0

    if has_js and (has_wallet or has_contract):
        return "drainer_operator"
    if has_contract and has_wallet:
        return "onchain_cluster"
    if has_dom and has_reg:
        return "phishing_cluster"
    if has_dom and types.get(NodeType.TLS_CERT, 0) > 0:
        return "infra_reuse"
    return "unclustered"
