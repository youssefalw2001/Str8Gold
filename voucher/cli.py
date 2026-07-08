"""voucher CLI."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from commonkit.session import build_session
from voucher.orchestrator import full_audit


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="voucher",
        description="Gift card / promo code / referral fuzzer. Space detection, "
                    "predictability analysis, enumeration, PIN brute, redemption race.")
    p.add_argument("--samples-file", required=True,
                   help="Newline-delimited file of sample known codes (>= 3)")
    p.add_argument("--balance-endpoint",
                   help="Balance/status endpoint template, e.g. 'https://api/balance?code=CODE'")
    p.add_argument("--redeem-endpoint",
                   help="Redemption endpoint (for race probe), e.g. 'https://api/redeem'")
    p.add_argument("--pin-endpoint",
                   help="PIN-required endpoint template, e.g. 'https://api/redeem?code=CODE&pin=PIN'")
    p.add_argument("--pin-length", type=int, default=4)
    p.add_argument("--known-code",
                   help="A known valid code for PIN brute + race probe")
    p.add_argument("--enum-tries", type=int, default=200)
    p.add_argument("--race-concurrency", type=int, default=20)
    p.add_argument("--token", help="Bearer token for authenticated probes")
    p.add_argument("--json", help="Write JSON report")
    p.add_argument("--html", help="Write HTML report")
    p.add_argument("-v", "--verbose", action="count", default=0)
    return p


async def _run(args) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose > 1 else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    samples = [l.strip() for l in Path(args.samples_file).read_text().splitlines()
               if l.strip()]
    if len(samples) < 3:
        print("Need at least 3 sample codes in --samples-file")
        return 2

    session = build_session()
    try:
        headers = {"Authorization": f"Bearer {args.token}"} if args.token else {}
        report = await full_audit(
            session,
            sample_codes=samples,
            balance_endpoint=args.balance_endpoint,
            redeem_endpoint=args.redeem_endpoint,
            pin_endpoint=args.pin_endpoint,
            pin_length=args.pin_length,
            enum_tries=args.enum_tries,
            race_concurrency=args.race_concurrency,
            known_valid_code=args.known_code,
            auth_headers=headers,
        )
    finally:
        await session.close()

    _emit(report, args.json, args.html)
    return 1 if any(f.severity.value >= 3 for f in report.findings) else 0


def _emit(report, json_path, html_path) -> None:
    print("=" * 72)
    print(f"voucher summary — {report.target}")
    print("-" * 72)
    counts = report.by_severity()
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        print(f"  {k:10s} {counts.get(k, 0)}")
    print(f"  TOTAL      {counts.get('TOTAL', 0)}")
    print("-" * 72)
    for f in sorted(report.findings, key=lambda x: -x.severity.value):
        print(f"  [{f.severity.name:8s}] {f.module:14s}  {f.title}")
    print("-" * 72)
    print(f"Stats: {report.stats}")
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
