"""Console + HTML rendering of scan results."""
from __future__ import annotations

from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .findings import FindingBucket, Severity


_SEVERITY_STYLE = {
    "CRITICAL": "bold red on white",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}


def render_console(
    results: dict[str, FindingBucket],
    console: Console,
    min_severity: str = "INFO",
) -> None:
    threshold = Severity.from_string(min_severity)
    for target, bucket in results.items():
        summary = bucket.summary()
        badges = " ".join(
            f"[{_SEVERITY_STYLE[s]}]{s}={summary[s]}[/]"
            for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        )
        console.print(Panel.fit(
            badges,
            title=f"[bold]{target}[/bold]",
            subtitle=f"total={summary['TOTAL']}",
        ))

        if not bucket.items:
            console.print("  [green]no findings[/green]")
            continue

        table = Table(box=box.SIMPLE_HEAD, show_lines=False, expand=True)
        table.add_column("SEV", width=9)
        table.add_column("MODULE", width=22)
        table.add_column("TITLE", overflow="fold")
        table.add_column("TARGET", overflow="fold")

        for f in bucket.sorted():
            if f.severity < threshold:
                continue
            table.add_row(
                f"[{_SEVERITY_STYLE[f.severity.name]}]{f.severity.name}[/]",
                f.module,
                f.title,
                f.target,
            )
        console.print(table)


_HTML_TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"><title>SentinelScan Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #111; background:#f5f5f7; }
  h1 { margin: 0 0 4px 0; }
  h2 { margin: 24px 0 8px 0; word-break: break-all; }
  .target { background:#fff; padding: 16px 20px; margin: 16px 0; border-radius:10px;
            box-shadow: 0 1px 3px rgba(0,0,0,.08); }
  .summary { margin: 4px 0 12px 0; }
  .summary span { display:inline-block; padding: 3px 9px; margin-right: 6px;
                  border-radius: 4px; font-size: 12px; font-weight: 600; }
  .sev-CRITICAL { background:#7a0000; color:#fff; }
  .sev-HIGH     { background:#c00; color:#fff; }
  .sev-MEDIUM   { background:#e0a800; color:#111; }
  .sev-LOW      { background:#2c8ac9; color:#fff; }
  .sev-INFO     { background:#666; color:#fff; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #eee; vertical-align: top; }
  th { background:#f0f0f0; }
  pre { background:#111; color:#eee; padding: 10px; border-radius: 4px;
        overflow-x: auto; font-size: 12px; max-width: 100%; white-space: pre-wrap; word-break: break-all; }
  details summary { cursor: pointer; color: #06c; margin-top: 4px; }
  .rem { color: #444; font-style: italic; margin-top: 4px; display: block; }
</style>
</head><body>
<h1>SentinelScan Report</h1>
<p>Targets scanned: __TARGETS__ &middot; Findings: __TOTAL__</p>
__BODY__
</body></html>"""


def _escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
    )


def _sev_badges(summary: dict[str, int]) -> str:
    parts = []
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        parts.append(f'<span class="sev-{s}">{s}: {summary[s]}</span>')
    parts.append(f'<span>Total: {summary["TOTAL"]}</span>')
    return " ".join(parts)


def render_html(results: dict[str, FindingBucket], out_path: Path) -> None:
    sections = []
    total = 0
    for target, bucket in results.items():
        total += len(bucket)
        rows = []
        for f in bucket.sorted():
            evidence = ""
            if f.evidence:
                evidence = (
                    '<details><summary>evidence</summary>'
                    f'<pre>{_escape(f.evidence[:4000])}</pre></details>'
                )
            remediation = ""
            if f.remediation:
                remediation = f'<span class="rem">{_escape(f.remediation)}</span>'
            rows.append(
                '<tr>'
                f'<td><span class="sev-{f.severity.name}">{f.severity.name}</span></td>'
                f'<td>{_escape(f.module)}</td>'
                f'<td><strong>{_escape(f.title)}</strong><br/>{_escape(f.detail)}'
                f'{remediation}{evidence}</td>'
                f'<td>{_escape(f.target)}</td>'
                '</tr>'
            )
        table_html = (
            '<table><thead><tr><th>SEV</th><th>MODULE</th>'
            '<th>FINDING</th><th>TARGET</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table>'
            if rows else "<p><em>No findings.</em></p>"
        )
        sections.append(
            f'<div class="target"><h2>{_escape(target)}</h2>'
            f'<div class="summary">{_sev_badges(bucket.summary())}</div>'
            f'{table_html}</div>'
        )
    html = (
        _HTML_TEMPLATE
        .replace("__TARGETS__", str(len(results)))
        .replace("__TOTAL__", str(total))
        .replace("__BODY__", "\n".join(sections))
    )
    out_path.write_text(html, encoding="utf-8")
