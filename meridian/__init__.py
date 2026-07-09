"""Meridian - Multi-surface threat attribution engine.

Given any indicator of compromise (URL, domain, wallet, contract, JS bundle
fingerprint, IP), reconstruct the full campaign graph across DNS, WHOIS,
certificate transparency, HTTP surfaces, JavaScript bundle fingerprints,
EVM chains (10 via Etherscan v2), Solana, and multi-hop funding flow.

Output: a merged campaign graph with confidence-scored attribution.
"""
from __future__ import annotations

__version__ = "1.0.0"

from meridian.graph import CampaignGraph
from meridian.node import Node, Edge, NodeType, EdgeType, parse_ioc
from meridian.orchestrator import Orchestrator, ExpansionBudget

__all__ = [
    "CampaignGraph",
    "Node",
    "Edge",
    "NodeType",
    "EdgeType",
    "parse_ioc",
    "Orchestrator",
    "ExpansionBudget",
]
