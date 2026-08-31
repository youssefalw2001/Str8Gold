"""Shared CLI helpers — common argument groups and report output.

Every tool's ``cli.py`` can call:
  - ``add_output_args(parser)``  → adds --json, --html, -v/--verbose
  - ``add_tls_args(parser)``     → adds --verify-tls
  - ``setup_logging(verbose)``   → consistent logging config
  - ``emit_report(report, ...)`` → unified severity table + finding list
  - ``write_reports(report, json_path, html_path)`` → write + print paths

Exit code convention (document in README):
  0 = clean (nothing HIGH or above)
  1 = findings of HIGH or CRITICAL severity
  2 = tool-specific error / special verdict (e.g. omen LIKELY_RUG)
"""
from __future__ import annotations

import argparse
import logging
from typing import Any

from commonkit.report import Report


# --- Argument group builders ------------------------------------------------

def add_output_args(parser: argparse.ArgumentParser) -> None:
    """Add --json, --html, -v/--verbose."""
    parser.add_argument("--json", help="Write JSON report to path")
    parser.add_argument("--html", help="Write HTML report to path")
    parser.add_argument("-v", "--verbose", action="count", default=0)


def add_tls_args(parser: argparse.ArgumentParser) -> None:
    """Add --verify-tls (default off for audit tools)."""
    parser.add_argument(
        "--verify-tls", action="store_true", default=False,
        help="Enable TLS certificate verification (default: off)",
    )


# --- Logging ----------------------------------------------------------------

def setup_logging(verbose: int) -> None:
    """Configure root logging from the -v count."""
    level = logging.WARNING
    if verbose == 1:
        level = logging.INFO
    elif verbose >= 2:
        level = logging.DEBUG
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


# --- Report output ----------------------------------------------------------

_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def emit_report(
    report: Report,
    *,
    tool_name: str | None = None,
    max_findings: int = 30,
    extra_stats: dict[str, Any] | None = None,
) -> None:
    """Print a uniform severity table + top findings to stdout."""
    name = tool_name or report.tool
    print("=" * 76)
    print(f"{name} — {report.target}")
    print("-" * 76)

    counts = report.by_severity()
    for k in _SEVERITY_ORDER:
        print(f"  {k:10s} {counts.get(k, 0)}")
    print(f"  {'TOTAL':10s} {counts.get('TOTAL', 0)}")

    if report.stats:
        print("-" * 76)
        for k, v in report.stats.items():
            if isinstance(v, dict):
                print(f"  {k}:")
                for ik, iv in v.items():
                    print(f"    {ik}: {iv}")
            else:
                print(f"  {k}: {v}")

    if extra_stats:
        for k, v in extra_stats.items():
            print(f"  {k}: {v}")

    print("-" * 76)
    shown = sorted(report.findings, key=lambda x: -x.severity.value)[:max_findings]
    for f in shown:
        print(f"  [{f.severity.name:8s}] {f.module:25s}  {f.title}")
    remaining = len(report.findings) - len(shown)
    if remaining > 0:
        print(f"  ... and {remaining} more findings")
    print("=" * 76)


def write_reports(
    report: Report,
    json_path: str | None,
    html_path: str | None,
) -> None:
    """Write JSON / HTML reports if paths are provided."""
    if json_path:
        p = report.write_json(json_path)
        print(f"JSON report → {p}")
    if html_path:
        p = report.write_html(html_path)
        print(f"HTML report → {p}")


def exit_code_from_report(report: Report) -> int:
    """0 if clean, 1 if HIGH+ findings exist."""
    if any(f.severity.value >= 3 for f in report.findings):
        return 1
    return 0
