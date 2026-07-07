"""Console + HTML rendering of scan results, with unified risk verdict."""
from __future__ import annotations

from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .findings import FindingBucket, Severity
from .risk_score import score_bucket


_SEVERITY_STYLE = {
    "CRITICAL": "bold red on white",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}

_VERDICT_STYLE = {
    "MALICIOUS": "bold white on red",
    "DANGEROUS": "bold red",
    "SUSPECT":   "bold yellow",
    "LOW":       "cyan",
    "SAFE":      "bold green",
}


def render_console(
    results: dict[str, FindingBucket],
    console: Console,
    min_severity: str = "INFO",
) -> None:
    threshold = Severity.from_string(min_severity)
    for target, bucket in results.items():
        risk = score_bucket(bucket)
        summary = bucket.summary()

        verdict_line = (
            f"[{_VERDICT_STYLE[risk.verdict]}] {risk.verdict} [/]"
            f"  score=[bold]{risk.score:.1f}[/]/100"
        )
        badges = " ".join(
            f"[{_SEVERITY_STYLE[s]}]{s}={summary[s]}[/]"
            for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        )
        body = f"{verdict_line}\n{badges}"
        if risk.reasons:
            body += "\n\n[bold]top drivers:[/bold]\n" + "\n".join(
                f"  - {r}" for r in risk.reasons
            )

        console.print(Panel.fit(
            body,
            title=f"[bold]{target}[/bold]",
            subtitle=f"total findings={summary['TOTAL']}",
        ))

        if not bucket.items:
            console.print("  [green]no findings[/green]")
            continue

        table = Table(box=box.SIMPLE_HEAD, show_lines=False, expand=True)
        table.add_column("SEV", width=9)
        table.add_column("MODULE", width=24)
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
  .verdict-row { display:flex; align-items:center; gap:14px; flex-wrap: wrap;
                 margin-bottom: 10px; }
  .verdict { display:inline-block; padding: 6px 14px; border-radius: 999px;
             font-weight: 700; letter-spacing: 1px; font-size: 13px; }
  .v-MALICIOUS { background:#7a0000; color:#fff; }
  .v-DANGEROUS { background:#c00; color:#fff; }
  .v-SUSPECT   { background:#e0a800; color:#111; }
  .v-LOW       { background:#2c8ac9; color:#fff; }
  .v-SAFE      { background:#137a3b; color:#fff; }
  .score { font-size: 28px; font-weight: 700; }
  .score-bar { flex-grow: 1; height: 10px; background:#eee; border-radius: 5px;
               position: relative; overflow: hidden; min-width: 200px; }
  .score-bar > div { height: 100%; background: linear-gradient(90deg,#137a3b 0%,
                     #e0a800 40%, #c00 70%, #7a0000 100%); }
  .summary { margin: 4px 0 12px 0; }
  .summary span { display:inline-block; padding: 3px 9px; margin-right: 6px;
                  border-radius: 4px; font-size: 12px; font-weight: 600; }
  .sev-CRITICAL { background:#7a0000; color:#fff; }
  .sev-HIGH     { background:#c00; color:#fff; }
  .sev-MEDIUM   { background:#e0a800; color:#111; }
  .sev-LOW      { background:#2c8ac9; color:#fff; }
  .sev-INFO     { background:#666; color:#fff; }
  .reasons { background:#faf7ec; border-left: 3px solid #e0a800; padding: 10px 14px;
             margin: 8px 0 14px 0; font-size: 13px; }
  .reasons ul { margin: 4px 0; padding-left: 18px; }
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
        risk = score_bucket(bucket)
        risk_pct = min(100.0, max(0.0, risk.score))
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
        reasons_html = ""
        if risk.reasons:
            reasons_html = (
                '<div class="reasons"><strong>Top drivers of this score:</strong>'
                '<ul>' +
                "".join(f"<li>{_escape(r)}</li>" for r in risk.reasons) +
                '</ul></div>'
            )
        sections.append(
            f'<div class="target"><h2>{_escape(target)}</h2>'
            f'<div class="verdict-row">'
            f'<span class="verdict v-{risk.verdict}">{risk.verdict}</span>'
            f'<span class="score">{risk.score:.1f}</span>'
            f'<div class="score-bar" title="risk 0-100">'
            f'<div style="width:{risk_pct:.1f}%"></div></div>'
            f'</div>'
            f'<div class="summary">{_sev_badges(bucket.summary())}</div>'
            f'{reasons_html}'
            f'{table_html}</div>'
        )
    html = (
        _HTML_TEMPLATE
        .replace("__TARGETS__", str(len(results)))
        .replace("__TOTAL__", str(total))
        .replace("__BODY__", "\n".join(sections))
    )
    out_path.write_text(html, encoding="utf-8")
