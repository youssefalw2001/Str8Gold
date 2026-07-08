"""Command-line entry point."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from rich.console import Console

from .integrity import BaselineStore, ManifestStore
from .intel_feed import (
    DEFAULT_CACHE_PATH as INTEL_DEFAULT_CACHE,
    cache_age_seconds,
    refresh_intel_feed,
)
from .modules.intel_module import reset_intel_cache
from .notify import notify, valid_threshold
from .report import render_console, render_html
from .risk_score import score_bucket
from .scanner import scan_targets


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="sentinelscan",
        description="SentinelScan — Web3 site vulnerability assessment engine.",
    )
    # -- Targets --
    p.add_argument(
        "targets", nargs="*",
        help="Target URLs. Provide multiple or use --targets-file.",
    )
    p.add_argument(
        "-f", "--targets-file", type=Path,
        help="File containing target URLs, one per line (# comments allowed).",
    )
    # -- Scan controls --
    p.add_argument(
        "-c", "--concurrency", type=int, default=20,
        help="Max concurrent HTTP requests (default: 20).",
    )
    p.add_argument(
        "-t", "--timeout", type=float, default=15.0,
        help="Per-request timeout in seconds (default: 15).",
    )
    p.add_argument(
        "--no-injection", action="store_true",
        help="Skip active injection probes (XSS reflection, open redirect).",
    )
    p.add_argument(
        "--verify-tls", action="store_true",
        help="Verify TLS certificates against the trust store (default: off).",
    )
    p.add_argument(
        "--severity-min", default="INFO",
        choices=("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
        help="Minimum severity to include in console output.",
    )
    # -- Outputs --
    p.add_argument("--json", type=Path, help="Write findings to JSON at this path.")
    p.add_argument("--html", type=Path, help="Write findings to HTML at this path.")
    # -- Intel feed --
    p.add_argument(
        "--refresh-intel", action="store_true",
        help=("Fetch community drainer / phishing feeds and refresh the local "
              "cache, then exit. No scan is performed."),
    )
    p.add_argument(
        "--intel-cache", type=Path, default=INTEL_DEFAULT_CACHE,
        help=f"Intel cache path (default: {INTEL_DEFAULT_CACHE}).",
    )
    # -- Integrity baseline --
    p.add_argument(
        "--baseline", type=Path,
        help=("Path to a bundle-integrity baseline file. First scan writes it; "
              "subsequent scans diff against it and report drift."),
    )
    p.add_argument(
        "--baseline-update", action="store_true",
        help=("Rewrite the baseline with the current scan's hashes (use after "
              "a legitimate deploy)."),
    )
    # -- CI Manifest --
    p.add_argument(
        "--manifest", type=Path,
        help=("Path to a CI-produced asset manifest (JSON). Compares live assets "
              "against known-good build output — catches compromise even on first scan."),
    )
    # -- Runtime module --
    p.add_argument(
        "--runtime", action="store_true",
        help=("Enable headless-browser runtime instrumentation (requires "
              "`pip install \"sentinelscan[runtime]\"` and `playwright install "
              "chromium`)."),
    )
    # -- On-chain enrichment --
    p.add_argument(
        "--enrich", action="store_true",
        help=("Enable on-chain enrichment: validate leaked keys cryptographically "
              "and look up balance/authority/activity. Attaches dollar values to findings."),
    )
    # -- Webhook notify --
    p.add_argument(
        "--webhook", type=str,
        help="Webhook URL for notifications (Slack / Discord auto-detected).",
    )
    p.add_argument(
        "--notify-on", type=str, default="DANGEROUS",
        help=("Verdict tier at or above which to notify. One of "
              "SAFE / LOW / SUSPECT / DANGEROUS / MALICIOUS (default: DANGEROUS)."),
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


def _handle_refresh_intel(ns: argparse.Namespace, console: Console) -> int:
    console.print(f"[cyan]refreshing intel feeds -> {ns.intel_cache}[/cyan]")
    merged, results = asyncio.run(refresh_intel_feed(
        cache_path=ns.intel_cache, verify_tls=ns.verify_tls,
    ))
    for r in results:
        status = "[green]ok[/green]" if r.ok else f"[red]{r.error}[/red]"
        console.print(
            f"  {r.name:>28}  {status:<40}  "
            f"hosts+={len(r.parsed.hosts):<6} "
            f"eth+={len(r.parsed.eth_addresses):<5} "
            f"sol+={len(r.parsed.sol_addresses):<5}"
        )
    console.print(
        f"[cyan]merged:[/cyan] hosts={len(merged.hosts)} "
        f"eth={len(merged.eth_addresses)} sol={len(merged.sol_addresses)}"
    )
    # Reset intel_module memoization so the next in-process scan picks up
    # the refreshed feed.
    reset_intel_cache()
    return 0 if any(r.ok for r in results) else 3


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    console = Console()

    if ns.refresh_intel:
        return _handle_refresh_intel(ns, console)

    if ns.webhook and not valid_threshold(ns.notify_on):
        console.print(f"[red]invalid --notify-on value: {ns.notify_on}[/red]")
        return 2

    targets = _load_targets(ns)
    if not targets:
        console.print(
            "[red]No targets provided.[/red] Use positional args or --targets-file."
        )
        return 2

    # Report intel-cache age so operators know how fresh the intel is.
    age = cache_age_seconds(ns.intel_cache)
    if age is not None:
        console.print(
            f"[dim]intel cache age: {int(age // 60)}m "
            f"({ns.intel_cache})[/dim]"
        )
    else:
        console.print(
            "[dim]intel cache: none — run with --refresh-intel to populate[/dim]"
        )

    # Prepare baseline store if requested.
    baseline_store: BaselineStore | None = None
    if ns.baseline:
        baseline_store = BaselineStore(ns.baseline)
        loaded = baseline_store.load()
        console.print(
            f"[dim]baseline: {ns.baseline} "
            f"({'loaded' if loaded else 'new'})[/dim]"
        )

    # Prepare manifest store if requested.
    manifest_store: ManifestStore | None = None
    if ns.manifest:
        manifest_store = ManifestStore(ns.manifest)
        loaded = manifest_store.load()
        if loaded:
            console.print(
                f"[dim]manifest: {ns.manifest} "
                f"(build_id={manifest_store.build_id}, "
                f"{len(manifest_store)} assets)[/dim]"
            )
        else:
            console.print(
                f"[red]manifest: {ns.manifest} — failed to load[/red]"
            )
            manifest_store = None

    console.print(
        f"[cyan]sentinelscan[/cyan] :: {len(targets)} target(s) "
        f"| concurrency={ns.concurrency} timeout={ns.timeout}s "
        f"| injection={'off' if ns.no_injection else 'on'} "
        f"| runtime={'on' if ns.runtime else 'off'}"
    )

    results = asyncio.run(scan_targets(
        targets,
        concurrency=ns.concurrency,
        timeout=ns.timeout,
        run_injection=not ns.no_injection,
        verify_tls=ns.verify_tls,
        run_runtime=ns.runtime,
        baseline_store=baseline_store,
        baseline_update=ns.baseline_update,
        manifest_store=manifest_store,
        enrich=ns.enrich,
    ))

    render_console(results, console, min_severity=ns.severity_min)

    # v2.2.1: Print honest severity guidance after results
    console.print()
    console.print(
        "[dim]────────────────────────────────────────────────────────[/dim]"
    )
    console.print(
        "[dim]SEVERITY GUIDE (v2.2.1):[/dim]"
    )
    console.print(
        "[dim]  CRITICAL = Confirmed exploit chain (leaked key, active phish)[/dim]"
    )
    console.print(
        "[dim]  HIGH     = Verified vulnerability, requires prerequisite to exploit[/dim]"
    )
    console.print(
        "[dim]  MEDIUM   = Best-practice violation with real but indirect risk[/dim]"
    )
    console.print(
        "[dim]  LOW/INFO = Hygiene finding, not directly exploitable[/dim]"
    )
    console.print(
        "[dim]  ⚠ Install keyhunter deps (base58, nacl, coincurve) to reduce[/dim]"
    )
    console.print(
        "[dim]    ethereum_private_key FPs from curve constants.[/dim]"
    )
    console.print(
        "[dim]────────────────────────────────────────────────────────[/dim]"
    )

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

    if ns.webhook:
        console.print(
            f"[cyan]webhook:[/cyan] posting on verdict >= {ns.notify_on.upper()}"
        )
        outcomes = asyncio.run(notify(
            ns.webhook, results, threshold=ns.notify_on, verify_tls=ns.verify_tls,
        ))
        for target, ok, msg in outcomes:
            marker = "[green]sent[/green]" if ok else "[red]fail[/red]"
            console.print(f"  {marker}  {target}  ({msg})")

    critical_or_high = sum(
        1 for b in results.values() for f in b.items if int(f.severity) >= 3
    )
    return 1 if critical_or_high else 0


if __name__ == "__main__":
    sys.exit(main())
