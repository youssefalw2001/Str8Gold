"""wraith CLI."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from commonkit.session import build_session
from wraith.orchestrator import Config, Orchestrator


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wraith",
        description=(
            "Auth token bypass matrix scanner. Runs 47 documented "
            "JWT/session/header attacks against every auth-gated endpoint."
        ),
    )
    p.add_argument("--url", required=True, help="Target seed URL")
    p.add_argument("--token", required=True,
                   help="A valid session/JWT token for the target (any privilege level)")
    p.add_argument("--auth-header", default="Authorization",
                   help="Header used for auth (default: Authorization). Use 'Cookie' for cookie-based sessions.")
    p.add_argument("--jwks-url",
                   help="Attacker-controlled JWKs URL for jku/x5u swap tests")
    p.add_argument("--public-key-file",
                   help="File containing server's PEM public key (for algorithm confusion tests)")
    p.add_argument("--extra-secrets-file",
                   help="Path to newline-delimited additional secrets for HS256 brute")
    p.add_argument("--concurrency", type=int, default=12)
    p.add_argument("--no-crawl", action="store_true", help="Skip HTML crawl; only use wordlist")
    p.add_argument("--verify-tls", action="store_true", default=False,
                   help="Enable TLS certificate verification (default: off)")

    p.add_argument("--json", help="Write JSON report")
    p.add_argument("--html", help="Write HTML report")
    p.add_argument("-v", "--verbose", action="count", default=0)
    return p


async def _run(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose > 1 else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    pubkey = None
    if args.public_key_file:
        pubkey = Path(args.public_key_file).read_bytes()
    extras: list[str] = []
    if args.extra_secrets_file:
        extras = [
            line.strip() for line in
            Path(args.extra_secrets_file).read_text().splitlines() if line.strip()
        ]

    cfg = Config(
        target_url=args.url,
        valid_token=args.token,
        auth_header=args.auth_header,
        attacker_jwks_url=args.jwks_url,
        server_public_key=pubkey,
        extra_secrets=extras,
        concurrency=args.concurrency,
        crawl=not args.no_crawl,
    )
    session = build_session(concurrency=args.concurrency, verify_tls=args.verify_tls)
    try:
        orch = Orchestrator(session, cfg)
        report = await orch.run()
    finally:
        await session.close()

    _print_summary(report)
    if args.json:
        p = report.write_json(args.json)
        print(f"JSON report -> {p}")
    if args.html:
        p = report.write_html(args.html)
        print(f"HTML report -> {p}")
    return 1 if any(f.severity.value >= 3 for f in report.findings) else 0


def _print_summary(report) -> None:
    print("=" * 72)
    print(f"wraith summary — target: {report.target}")
    print("-" * 72)
    counts = report.by_severity()
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        print(f"  {k:10s}  {counts.get(k, 0)}")
    print(f"  {'TOTAL':10s}  {counts.get('TOTAL', 0)}")
    print("-" * 72)
    print(f"Stats: {report.stats}")
    print("=" * 72)
    for f in sorted(report.findings, key=lambda x: -x.severity.value)[:20]:
        print(f"  [{f.severity.name:8s}] {f.module:14s}  {f.title}")
        print(f"                {f.target}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return asyncio.run(_run(args))


if __name__ == "__main__":
    sys.exit(main())
