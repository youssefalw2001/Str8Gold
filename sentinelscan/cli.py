"""Command-line entry point."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from rich.console import Console

from .report import render_console, render_html
from .risk_score import score_bucket
from .scanner import scan_targets


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="sentinelscan",
        description="SentinelScan — Web3 site vulnerability assessment engine.",
    )
    p.add_argument(
        "targets", nargs="*",
        help="Target URLs. Provide multiple or use --targets-file.",
    )
    p.add_argument(
        "-f", "--targets-file", type=Path,
        help="File containing target URLs, one per line (# comments allowed).",
    )
    p.add_argument(
        "-c", "--concurrency", type=int, default=20,
        help="Max concurrent HTTP requests (default: 20).",
    )
    p.add_argument(
        "-t", "--timeout", type=float, default=15.0,
        help="Per-request timeout in seconds (default: 15).",
    )
    p.add_argument("--json", type=Path, help="Write findings to JSON at this path.")
    p.add_argument("--html", type=Path, help="Write findings to HTML at this path.")
    p.add_argument(
        "--no-injection", action="store_true",
        help="Skip active injection probes (XSS reflection, open redirect).",
    )
    p.add_argument(
        "--verify-tls", action="store_true",
        help="Verify TLS certificates against the trust store (default: off for scan reach).",
    )
    p.add_argument(
        "--severity-min", default="INFO",
        choices=("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
        help="Minimum severity to include in console output.",
    )
    return p.parse_args(argv)


def _load_targets(ns: argparse.Namespace) -> list[str]:
    targets: list[str] = list(ns.targets)
    if ns.targets_file:
        for line in ns.targets_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    return targets


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    console = Console()
    targets = _load_targets(ns)
    if not targets:
        console.print(
            "[red]No targets provided.[/red] Use positional args or --targets-file."
        )
        return 2

    console.print(
        f"[cyan]sentinelscan[/cyan] :: {len(targets)} target(s) "
        f"| concurrency={ns.concurrency} timeout={ns.timeout}s "
        f"| injection={'off' if ns.no_injection else 'on'}"
    )

    results = asyncio.run(scan_targets(
        targets,
        concurrency=ns.concurrency,
        timeout=ns.timeout,
        run_injection=not ns.no_injection,
        verify_tls=ns.verify_tls,
    ))

    render_console(results, console, min_severity=ns.severity_min)

    if ns.json:
        payload = {}
        for t, b in results.items():
            payload[t] = b.summary() | {
                "risk": score_bucket(b).to_dict(),
                "findings": [f.to_dict() for f in b.sorted()],
            }
        ns.json.write_text(json.dumps(payload, indent=2))
        console.print(f"[cyan]JSON report:[/cyan] {ns.json}")

    if ns.html:
        render_html(results, ns.html)
        console.print(f"[cyan]HTML report:[/cyan] {ns.html}")

    critical_or_high = sum(
        1 for b in results.values() for f in b.items if int(f.severity) >= 3
    )
    return 1 if critical_or_high else 0


if __name__ == "__main__":
    sys.exit(main())
