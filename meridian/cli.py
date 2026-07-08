"""Meridian CLI.

Usage:
    python -m meridian expand <ioc> [<ioc> ...] [options]

Examples:
    python -m meridian expand https://suspect-site.example
    python -m meridian expand 0xabcdef... --chain contract:polygon
    python -m meridian expand suspect.example --depth 4 --max-nodes 800 \\
        --html report.html --json report.json --cypher report.cypher
    python -m meridian cache-stats
    python -m meridian cache-purge
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

from meridian.cache import Cache
from meridian.collectors import (
    EVMCollector, HTTPCollector, PKICollector, SolanaCollector, WhoisCollector,
)
from meridian.graph import CampaignGraph
from meridian.node import parse_ioc
from meridian.orchestrator import ExpansionBudget, Orchestrator
from meridian.report import to_cypher, to_html, to_json, to_mermaid
from meridian.scoring import score_and_label
from meridian.similarity import run_all as run_similarity


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="meridian",
        description="Multi-surface threat attribution engine.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    exp = sub.add_parser("expand", help="Expand from one or more IoCs.")
    exp.add_argument("iocs", nargs="+", help="URL, domain, wallet, contract, IP, or js:<sha>")
    exp.add_argument("--chain", help="Hint for ambiguous EVM/SOL addresses (e.g. contract:polygon)")
    exp.add_argument("--depth", type=int, default=3, help="Max expansion depth (default 3)")
    exp.add_argument("--max-nodes", type=int, default=500, help="Node budget cap")
    exp.add_argument("--max-time", type=float, default=180.0, help="Wall-clock cap (sec)")
    exp.add_argument("--chains", default="eth",
                     help="Comma-separated EVM chains (eth,bsc,polygon,arbitrum,...)")
    exp.add_argument("--no-whois", action="store_true", help="Skip WHOIS collector")
    exp.add_argument("--no-onchain", action="store_true", help="Skip EVM + Solana collectors")
    exp.add_argument("--no-http", action="store_true", help="Skip HTTP collector")

    exp.add_argument("--json", help="Write JSON report to path")
    exp.add_argument("--html", help="Write interactive HTML report to path")
    exp.add_argument("--cypher", help="Write Neo4j Cypher import to path")
    exp.add_argument("--mermaid", help="Write Mermaid diagram to path")
    exp.add_argument("--cache", default="~/.meridian/cache.sqlite", help="Cache DB path")
    exp.add_argument("--verbose", "-v", action="count", default=0)

    sub.add_parser("cache-stats", help="Print cache statistics")
    purge = sub.add_parser("cache-purge", help="Delete expired cache entries")
    purge.add_argument("--cache", default="~/.meridian/cache.sqlite")
    return p


async def _run_expand(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.INFO if args.verbose == 0
              else logging.DEBUG if args.verbose > 1
              else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    log = logging.getLogger("meridian.cli")

    seeds = []
    for raw in args.iocs:
        try:
            node = parse_ioc(raw, chain_hint=args.chain)
            seeds.append(node)
            log.info("seed: %s => %s", raw, node.id)
        except ValueError as e:
            log.error("bad IoC %r: %s", raw, e)
            return 2

    chains = [c.strip() for c in args.chains.split(",") if c.strip()]
    collectors = [PKICollector(), HTTPCollector()]
    if not args.no_whois:
        collectors.append(WhoisCollector())
    if not args.no_onchain:
        collectors.append(EVMCollector(chains=chains))
        collectors.append(SolanaCollector())
    if args.no_http:
        collectors = [c for c in collectors if not isinstance(c, HTTPCollector)]

    cache = Cache(args.cache)
    budget = ExpansionBudget(
        max_depth=args.depth,
        max_nodes=args.max_nodes,
        max_time_seconds=args.max_time,
    )
    orch = Orchestrator(collectors, cache=cache, budget=budget)

    graph = CampaignGraph()
    await orch.expand(seeds, graph=graph)

    sim_stats = run_similarity(graph)
    log.info("similarity pass added edges: %s", sim_stats)

    campaigns = score_and_label(graph)
    log.info("scored %d campaigns", len(campaigns))

    _print_summary(graph, campaigns, orch.stats, sim_stats)

    if args.json:
        p = to_json(graph, campaigns, args.json)
        log.info("wrote JSON report: %s", p)
    if args.html:
        p = to_html(graph, campaigns, args.html)
        log.info("wrote HTML report: %s", p)
    if args.cypher:
        p = to_cypher(graph, args.cypher)
        log.info("wrote Cypher script: %s", p)
    if args.mermaid:
        Path(args.mermaid).write_text(to_mermaid(graph, campaigns))
        log.info("wrote Mermaid diagram: %s", args.mermaid)

    cache.close()
    return 0


def _print_summary(graph, campaigns, orch_stats, sim_stats) -> None:
    stats = graph.to_dict()["stats"]
    print("=" * 72)
    print(f"Meridian expansion complete")
    print("-" * 72)
    print(f"  Nodes: {stats['node_count']}   Edges: {stats['edge_count']}   "
          f"Components: {stats['components']}")
    print("  Node types:")
    for t, c in sorted(stats['node_type_counts'].items(), key=lambda kv: -kv[1]):
        print(f"    {t:24s}  {c}")
    print("  Orchestrator stats:")
    for k, v in sorted(orch_stats.items()):
        print(f"    {k:24s}  {v}")
    print("  Similarity edges added:")
    for k, v in sim_stats.items():
        print(f"    {k:24s}  {v}")
    print("-" * 72)
    print(f"Campaigns ({len(campaigns)}):")
    for c in campaigns:
        print(f"  [{c.score:.2f}] {c.campaign_id}  "
              f"label={c.label}  size={c.size}  types={c.type_diversity}")
    print("=" * 72)


def _cache_stats(args: argparse.Namespace) -> int:
    cache = Cache(getattr(args, "cache", "~/.meridian/cache.sqlite"))
    print(cache.stats())
    cache.close()
    return 0


def _cache_purge(args: argparse.Namespace) -> int:
    cache = Cache(args.cache)
    removed = cache.purge_expired()
    print(f"purged {removed} expired entries")
    cache.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "expand":
        return asyncio.run(_run_expand(args))
    if args.cmd == "cache-stats":
        return _cache_stats(args)
    if args.cmd == "cache-purge":
        return _cache_purge(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
