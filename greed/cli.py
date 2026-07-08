"""greed CLI."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from commonkit.session import build_session
from greed.har_parser import parse_har
from greed.orchestrator import Orchestrator


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="greed",
        description="Economic-abuse business-logic fuzzer. Replays HAR "
                    "flows with role-aware parameter mutations.")
    p.add_argument("--har", required=True, help="HAR file to replay")
    p.add_argument("--filter", help="Regex; only replay URLs matching this")
    p.add_argument("--limit", type=int, default=200, help="Max requests to replay")
    p.add_argument("--json", help="Write JSON report")
    p.add_argument("--html", help="Write HTML report")
    p.add_argument("--concurrency", type=int, default=8)
    p.add_argument("-v", "--verbose", action="count", default=0)
    return p


async def _run(args) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose > 1 else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    requests = parse_har(args.har)
    if args.filter:
        import re as _re
        pat = _re.compile(args.filter)
        requests = [r for r in requests if pat.search(r.url)]
    requests = requests[: args.limit]

    session = build_session(concurrency=args.concurrency)
    try:
        orch = Orchestrator(session)
        report = await orch.run(requests)
    finally:
        await session.close()

    _print_summary(report)
    if args.json:
        report.write_json(args.json)
        print(f"JSON -> {args.json}")
    if args.html:
        report.write_html(args.html)
        print(f"HTML -> {args.html}")
    return 1 if any(f.severity.value >= 3 for f in report.findings) else 0


def _print_summary(report) -> None:
    print("=" * 72)
    print(f"greed summary — {report.target}")
    print("-" * 72)
    counts = report.by_severity()
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        print(f"  {k:10s} {counts.get(k, 0)}")
    print(f"  TOTAL      {counts.get('TOTAL', 0)}")
    print("-" * 72)
    print(f"Stats: {report.stats}")
    print("-" * 72)
    for f in sorted(report.findings, key=lambda x: -x.severity.value)[:30]:
        print(f"  [{f.severity.name:8s}] {f.module:20s}  {f.title}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return asyncio.run(_run(args))


if __name__ == "__main__":
    sys.exit(main())
