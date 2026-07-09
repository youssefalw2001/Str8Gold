"""phantom CLI."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from commonkit.session import build_session
from phantom.orchestrator import run


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phantom",
        description="OAuth 2.0 / OIDC / SAML attack framework.")
    p.add_argument("--url", required=True, help="Target base URL")
    p.add_argument("--client-id", required=True, help="OAuth client_id to use in probes")
    p.add_argument("--redirect-uri", required=True,
                   help="A legitimately-registered redirect_uri for the client")
    p.add_argument("--saml-response-file",
                   help="Path to a base64-encoded signed SAMLResponse (for XSW testing)")
    p.add_argument("--json", help="Write JSON report")
    p.add_argument("--html", help="Write HTML report")
    p.add_argument("-v", "--verbose", action="count", default=0)
    return p


async def _run(args) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose > 1 else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    saml_b64 = None
    if args.saml_response_file:
        saml_b64 = Path(args.saml_response_file).read_text().strip()

    session = build_session()
    try:
        report = await run(
            session, args.url,
            client_id=args.client_id,
            redirect_uri=args.redirect_uri,
            saml_signed_response_b64=saml_b64,
        )
    finally:
        await session.close()

    _emit(report, args.json, args.html)
    return 1 if any(f.severity.value >= 3 for f in report.findings) else 0


def _emit(report, json_path, html_path) -> None:
    print("=" * 72)
    print(f"phantom summary — {report.target}")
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
