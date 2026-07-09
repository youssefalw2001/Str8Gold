"""siphon CLI."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from commonkit.session import build_session
from siphon.orchestrator import discover, run


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="siphon",
        description="GraphQL abuse framework: introspection, alias flood, batch, "
                    "field-auth diff, depth bomb, CSRF probe.")
    p.add_argument("--url", required=True,
                   help="GraphQL endpoint (e.g. https://target/graphql) OR site root for discovery")
    p.add_argument("--discover", action="store_true",
                   help="Treat --url as a site root and probe common GraphQL paths")
    p.add_argument("--token", help="Bearer token for authenticated probes")
    p.add_argument("--auth-header", default="Authorization")
    p.add_argument("--aliases", type=int, default=100)
    p.add_argument("--depth", type=int, default=20)
    p.add_argument("--max-mutations", type=int, default=6)
    p.add_argument("--json", help="Write JSON report")
    p.add_argument("--html", help="Write HTML report")
    p.add_argument("-v", "--verbose", action="count", default=0)
    return p


async def _run(args) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose > 1 else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    session = build_session()
    try:
        endpoints = [args.url]
        if args.discover:
            endpoints = await discover(session, args.url)
            if not endpoints:
                print("No GraphQL endpoint found under", args.url)
                return 2
            print(f"Discovered {len(endpoints)} endpoint(s): {endpoints}")

        headers = {}
        if args.token:
            headers[args.auth_header] = f"Bearer {args.token}" \
                if args.auth_header.lower() == "authorization" else args.token

        combined = None
        for endpoint in endpoints:
            print(f"--- probing {endpoint} ---")
            report = await run(session, endpoint,
                                auth_headers=headers,
                                alias_count=args.aliases,
                                depth=args.depth,
                                max_mutations=args.max_mutations)
            _emit(report, args.json, args.html)
            combined = report
        return 1 if combined and any(f.severity.value >= 3
                                        for f in combined.findings) else 0
    finally:
        await session.close()


def _emit(report, json_path, html_path) -> None:
    print("=" * 72)
    print(f"siphon summary — {report.target}")
    print("-" * 72)
    counts = report.by_severity()
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        print(f"  {k:10s} {counts.get(k, 0)}")
    print(f"  TOTAL      {counts.get('TOTAL', 0)}")
    print("-" * 72)
    print(f"Stats: {report.stats}")
    print("-" * 72)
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
