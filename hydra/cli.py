"""hydra CLI."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from commonkit.session import build_session
from hydra.orchestrator import RunConfig, run


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hydra",
        description=("HTTP cache poisoning, parameter cloaking, request "
                     "smuggling, cache deception, and H2 downgrade audit."),
    )
    p.add_argument("--url", required=True, help="Target base URL")
    p.add_argument("--max-endpoints", type=int, default=25,
                   help="Cap on discovered endpoints probed (default 25)")
    p.add_argument("--skip-cache-poison", action="store_true")
    p.add_argument("--skip-param-cloak", action="store_true")
    p.add_argument("--skip-smuggle", action="store_true",
                   help="Skip request-smuggling probes (uses raw sockets)")
    p.add_argument("--skip-deception", action="store_true")
    p.add_argument("--skip-downgrade", action="store_true",
                   help="Skip HTTP/2 downgrade probes")
    p.add_argument("--concurrency", type=int, default=16)
    p.add_argument("--json", help="Write JSON report to path")
    p.add_argument("--html", help="Write HTML report to path")
    p.add_argument("--verify-tls", action="store_true",
                   help="Verify TLS (default off for audit)")
    p.add_argument("-v", "--verbose", action="count", default=0)
    return p


async def _run(args) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose > 1 else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    cfg = RunConfig(
        skip_cache_poison=args.skip_cache_poison,
        skip_param_cloak=args.skip_param_cloak,
        skip_smuggle=args.skip_smuggle,
        skip_deception=args.skip_deception,
        skip_downgrade=args.skip_downgrade,
        max_endpoints=args.max_endpoints,
    )
    session = build_session(
        concurrency=args.concurrency, verify_tls=args.verify_tls,
    )
    try:
        report = await run(session, args.url, config=cfg)
    finally:
        await session.close()

    _emit(report, args.json, args.html)
    return 1 if any(f.severity.value >= 3 for f in report.findings) else 0


def _emit(report, json_path, html_path) -> None:
    print("=" * 76)
    print(f"hydra summary — {report.target}")
    print("-" * 76)
    counts = report.by_severity()
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        print(f"  {k:10s} {counts.get(k, 0)}")
    print(f"  TOTAL      {counts.get('TOTAL', 0)}")
    print("-" * 76)
    print(f"Stats: {report.stats}")
    print("-" * 76)
    for f in sorted(report.findings, key=lambda x: -x.severity.value):
        print(f"  [{f.severity.name:8s}] {f.module:14s}  {f.title}")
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
