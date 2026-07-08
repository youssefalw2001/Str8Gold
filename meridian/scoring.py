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
  - A label chosen from ACTUAL cluster evidence, not just node-type presence.
    A single seed domain + its own DNS + WHOIS is "self_infrastructure",
    not "phishing_cluster". "phishing_cluster" requires MULTIPLE root
    domains sharing a registrant — i.e. clustering evidence beyond the
    seed's own resolved surface.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from meridian.graph import CampaignGraph
from meridian.node import Edge, EdgeType, Node, NodeKey, NodeType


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

        # Cluster-evidence signal: does this component contain a registrant
        # node that ties 2+ DIFFERENT root domains together? Only then can
        # we honestly claim a phishing cluster. Otherwise the "shared reg"
        # is trivially the seed being registered to itself.
        registrant_domain_counts: dict[NodeKey, int] = defaultdict(int)
        seed_domain_count = 0
        for e in graph.edges():
            if e.type != EdgeType.REGISTERED_BY:
                continue
            if e.src not in comp or e.dst not in comp:
                continue
            registrant_domain_counts[e.dst] += 1
        shared_reg_cluster = any(c >= 2 for c in registrant_domain_counts.values())

        # Similarity evidence: SIMILAR_TO edges linking distinct nodes inside
        # the component (produced by the post-expansion clustering pass).
        similarity_edges_in_comp = sum(
            1 for e in graph.edges()
            if e.type == EdgeType.SIMILAR_TO
            and e.src in comp and e.dst in comp
        )

        # Was this component seeded (i.e. is it the user's own scan surface)?
        seeded = any(
            "seed" in (graph.get_node(k).sources if graph.get_node(k) else set())
            for k in comp
        )

        # Score: 0..1
        size_norm = min(size / 50.0, 1.0)
        div_norm = min(type_diversity / 6.0, 1.0)
        cross_norm = min(cross_surface / 4.0, 1.0)
        onchain_bonus = 0.15 if (
            types.get(NodeType.CONTRACT_EVM, 0) or types.get(NodeType.CONTRACT_SOL, 0)
        ) else 0.0
        js_bonus = 0.1 if types.get(NodeType.JS_BUNDLE, 0) >= 2 else 0.0
        # Only credit clustering evidence when it's real
        cluster_bonus = 0.1 if (shared_reg_cluster or similarity_edges_in_comp) else 0.0

        raw = (0.4 * size_norm + 0.3 * div_norm + 0.15 * cross_norm
               + onchain_bonus + js_bonus + cluster_bonus)
        score = min(raw, 1.0)

        label = _label(types, shared_reg_cluster=shared_reg_cluster,
                        similarity_edges=similarity_edges_in_comp,
                        seeded=seeded)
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


def _label(
    types: Counter,
    *,
    shared_reg_cluster: bool = False,
    similarity_edges: int = 0,
    seeded: bool = False,
) -> str:
    """Choose a label based on ACTUAL cluster evidence, not just presence of
    node types. A single-seed expansion touching its own DNS + WHOIS is NOT
    a phishing cluster — it's an infrastructure self-map.

    Ordering matters: strongest evidence first.
    """
    has_wallet = types.get(NodeType.WALLET_EVM, 0) + types.get(NodeType.WALLET_SOL, 0) > 0
    has_contract = types.get(NodeType.CONTRACT_EVM, 0) + types.get(NodeType.CONTRACT_SOL, 0) > 0
    has_js = types.get(NodeType.JS_BUNDLE, 0) > 0
    has_reg = types.get(NodeType.WHOIS_REGISTRANT, 0) > 0
    n_dom = types.get(NodeType.DOMAIN, 0)
    has_tls = types.get(NodeType.TLS_CERT, 0) > 0

    # Strongest evidence: JS bundle + wallets/contracts on the same operator
    if has_js and (has_wallet or has_contract) and (shared_reg_cluster or similarity_edges):
        return "drainer_operator"
    if has_js and (has_wallet or has_contract):
        return "drainer_signal"  # weaker: no cluster evidence yet
    # On-chain campaign: contract + wallet + shared deployer/funder
    if has_contract and has_wallet and similarity_edges:
        return "onchain_cluster"
    # Real phishing cluster requires MULTIPLE domains behind one registrant
    if shared_reg_cluster and n_dom >= 2:
        return "phishing_cluster"
    # Similarity edges without shared reg -> weaker infra reuse signal
    if similarity_edges and n_dom >= 2:
        return "infra_reuse"
    # Cert-only overlap
    if has_tls and n_dom >= 2:
        return "infra_reuse"
    # Seeded scan that only mapped its own resolved infra
    if seeded and n_dom <= 2 and has_reg:
        return "self_infrastructure"
    if seeded:
        return "self_scan"
    return "unclustered"
