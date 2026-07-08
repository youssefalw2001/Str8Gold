"""deadlock CLI.

Subcommands:
  race    - fire N concurrent identical requests via single-packet HTTP/2
  flow    - run a state-machine flow from a JSON spec + enumerate variants
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

import aiohttp

from commonkit.session import build_session
from deadlock.orchestrator import probe_flow, race_endpoint
from deadlock.state_probes import Step


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="deadlock",
        description="HTTP/2 single-packet race + state-machine testing framework.")
    sub = p.add_subparsers(dest="cmd", required=True)

    race = sub.add_parser("race", help="Fire N identical requests concurrently")
    race.add_argument("--url", required=True)
    race.add_argument("--method", default="POST")
    race.add_argument("--header", "-H", action="append", default=[],
                      help="Header, format 'Key: Value' — repeatable")
    race.add_argument("--data", help="Request body (raw)")
    race.add_argument("--data-file", help="Request body loaded from file")
    race.add_argument("--concurrency", type=int, default=20)
    race.add_argument("--no-h2", action="store_true", help="Skip HTTP/2, use parallel HTTP/1.1")
    race.add_argument("--json", help="Write JSON report")
    race.add_argument("--html", help="Write HTML report")

    flow = sub.add_parser("flow", help="Run a state-machine flow with variants")
    flow.add_argument("--spec", required=True,
                      help="Path to JSON flow spec (list of steps)")
    flow.add_argument("--json", help="Write JSON report")
    flow.add_argument("--html", help="Write HTML report")

    return p


async def _run_race(args) -> int:
    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    body = None
    if args.data:
        body = args.data.encode()
    elif args.data_file:
        body = Path(args.data_file).read_bytes()

    report = await race_endpoint(
        args.url, method=args.method, headers=headers, body=body,
        concurrency=args.concurrency, prefer_h2=not args.no_h2,
    )
    _emit(report, args.json, args.html)
    return 1 if any(f.severity.value >= 3 for f in report.findings) else 0


async def _run_flow(args) -> int:
    spec = json.loads(Path(args.spec).read_text())
    flow: list[Step] = []
    for entry in spec:
        flow.append(Step(
            name=entry["name"],
            method=entry.get("method", "GET"),
            url=entry["url"],
            headers=entry.get("headers") or {},
            body=(entry["body"].encode() if isinstance(entry.get("body"), str)
                  else entry.get("body")),
            expect_status=entry.get("expect_status"),
            expect_body_contains=entry.get("expect_body_contains"),
        ))
    session = build_session()
    try:
        report = await probe_flow(session, flow)
    finally:
        await session.close()
    _emit(report, args.json, args.html)
    return 1 if any(f.severity.value >= 3 for f in report.findings) else 0


def _emit(report, json_path, html_path) -> None:
    print("=" * 72)
    print(f"deadlock summary — {report.target}")
    print("-" * 72)
    counts = report.by_severity()
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        print(f"  {k:10s} {counts.get(k, 0)}")
    print("-" * 72)
    print(f"Stats: {report.stats}")
    print("-" * 72)
    for f in report.findings:
        print(f"  [{f.severity.name:8s}] {f.module:14s}  {f.title}")
    if json_path:
        report.write_json(json_path)
        print(f"JSON -> {json_path}")
    if html_path:
        report.write_html(html_path)
        print(f"HTML -> {html_path}")


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    if args.cmd == "race":
        return asyncio.run(_run_race(args))
    if args.cmd == "flow":
        return asyncio.run(_run_flow(args))
    return 2


if __name__ == "__main__":
    sys.exit(main())
