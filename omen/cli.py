"""omen CLI."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from commonkit.session import build_session
from omen.fetcher import EVM_CHAINS, SOLANA_RPC
from omen.orchestrator import audit_evm, audit_solana
from omen.registry import load as load_registry


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="omen",
        description="Smart contract rugpull / honeypot / clone detector.",
    )
    p.add_argument("--address", required=True,
                   help="Contract address (0x... for EVM, base58 for Solana)")
    p.add_argument("--chain", required=True,
                   help=f"Chain: {', '.join(EVM_CHAINS)} | solana")
    p.add_argument("--rpc-url", help="Override the default JSON-RPC endpoint")
    p.add_argument("--registry",
                   help="Path to a JSON rug-family registry (see omen/registry.py)")
    p.add_argument("--json", help="Write JSON report to path")
    p.add_argument("--html", help="Write HTML report to path")
    p.add_argument("-v", "--verbose", action="count", default=0)
    return p


async def _run(args) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose > 1 else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    registry = None
    if args.registry:
        registry = load_registry(args.registry)

    session = build_session(verify_tls=True)
    try:
        chain = args.chain.lower()
        if chain == "solana":
            report = await audit_solana(session, args.address, rpc_url=args.rpc_url)
        else:
            report = await audit_evm(
                session, args.address, chain,
                rpc_url=args.rpc_url, registry=registry,
            )
    finally:
        await session.close()

    _emit(report, args.json, args.html)
    verdict = report.stats.get("verdict", "UNKNOWN")
    # Exit code: 1 for any HIGH+, 2 for LIKELY_RUG
    if verdict == "LIKELY_RUG":
        return 2
    if any(f.severity.value >= 3 for f in report.findings):
        return 1
    return 0


def _emit(report, json_path, html_path) -> None:
    print("=" * 76)
    print(f"omen — {report.target} on {report.stats.get('chain', 'unknown')}")
    print("-" * 76)
    print(f"Verdict: {report.stats.get('verdict', 'UNKNOWN')}")
    print(f"Bytecode size: {report.stats.get('bytecode_length', 0)} bytes")
    print(f"Selectors extracted: {report.stats.get('selector_count', 0)}")
    print(f"Selector fingerprint: {report.stats.get('selector_fingerprint', '')}")
    ls = report.stats.get("live_state", {})
    if ls:
        print(f"Token: {ls.get('name')} ({ls.get('symbol')}) "
              f"decimals={ls.get('decimals')} supply={ls.get('total_supply')}")
        print(f"Owner: {ls.get('owner')} renounced={ls.get('ownership_renounced')}")
        print(f"Paused: {ls.get('is_paused')}")
    print("-" * 76)
    counts = report.by_severity()
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        print(f"  {k:10s} {counts.get(k, 0)}")
    print(f"  TOTAL      {counts.get('TOTAL', 0)}")
    print("-" * 76)
    for f in sorted(report.findings, key=lambda x: -x.severity.value):
        print(f"  [{f.severity.name:8s}] {f.module:25s}  {f.title}")
    if json_path:
        report.write_json(json_path)
        print(f"JSON -> {json_path}")
    if html_path:
        report.write_html(html_path)
        print(f"HTML -> {html_path}")


def main(argv: list[str] | None = None) -> int:
    return asyncio.run(_run(build_parser().parse_args(argv)))


if __name__ == "__main__":
    sys.exit(main())
