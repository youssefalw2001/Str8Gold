"""Findings model + shared HTML/JSON report emitters."""
from __future__ import annotations

import html as htmllib
import json
from dataclasses import dataclass, field, asdict
from enum import IntEnum
from pathlib import Path
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name


SEVERITY_COLOR = {
    "INFO": "#8ea3b8", "LOW": "#4f9eff", "MEDIUM": "#ffcc00",
    "HIGH": "#ff8b3d", "CRITICAL": "#ff3d5c",
}


@dataclass
class Finding:
    tool: str
    module: str
    title: str
    severity: Severity
    target: str
    evidence: dict[str, Any] = field(default_factory=dict)
    reproduction: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


@dataclass
class Report:
    tool: str
    target: str
    findings: list[Finding] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    def add(self, f: Finding) -> None:
        self.findings.append(f)

    def by_severity(self) -> dict[str, int]:
        counts = {s.name: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.name] += 1
        counts["TOTAL"] = len(self.findings)
        return counts

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "target": self.target,
            "stats": {**self.stats, "counts": self.by_severity()},
            "findings": [f.to_dict() for f in self.findings],
        }

    def write_json(self, path: str | Path) -> Path:
        p = Path(path)
        p.write_text(json.dumps(self.to_dict(), indent=2, default=str))
        return p

    def write_html(self, path: str | Path) -> Path:
        rows = []
        for f in sorted(self.findings, key=lambda x: -int(x.severity)):
            color = SEVERITY_COLOR[f.severity.name]
            ev = htmllib.escape(json.dumps(f.evidence, indent=2, default=str))[:2000]
            repro = htmllib.escape(f.reproduction)[:1500]
            rows.append(
                f'<tr><td style="color:{color};font-weight:600">{f.severity.name}</td>'
                f'<td>{htmllib.escape(f.module)}</td>'
                f'<td>{htmllib.escape(f.title)}</td>'
                f'<td><details><summary>evidence</summary>'
                f'<pre>{ev}</pre></details>'
                f'<details><summary>reproduce</summary><pre>{repro}</pre></details>'
                f'<div style="opacity:.7">{htmllib.escape(f.remediation)}</div></td></tr>'
            )
        html_out = HTML_TEMPLATE.format(
            tool=htmllib.escape(self.tool),
            target=htmllib.escape(self.target),
            counts_json=htmllib.escape(json.dumps(self.by_severity())),
            rows="\n".join(rows) or '<tr><td colspan="4">no findings</td></tr>',
        )
        p = Path(path)
        p.write_text(html_out)
        return p


HTML_TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"/>
<title>{tool} \u2014 {target}</title>
<style>
body{{background:#0b0d10;color:#dcdcdc;font-family:system-ui,sans-serif;margin:0}}
header{{padding:14px 22px;background:#111418;border-bottom:1px solid #1f242c}}
h1{{margin:0;font-size:18px}}
main{{padding:20px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{padding:8px 10px;text-align:left;border-bottom:1px solid #1f242c;vertical-align:top}}
th{{color:#8ea3b8;text-transform:uppercase;font-size:11px;letter-spacing:.05em}}
pre{{background:#111418;padding:10px;border-radius:4px;overflow:auto;font-size:11px;margin:4px 0}}
details{{margin:4px 0}}
summary{{cursor:pointer;color:#4f9eff;font-size:12px}}
.counts{{display:flex;gap:12px;font-size:12px;color:#8ea3b8;margin-top:6px}}
.counts span{{padding:3px 8px;border-radius:3px;background:#151a20}}
</style></head><body>
<header>
  <h1>{tool} \u2014 {target}</h1>
  <div class="counts" id="counts"></div>
</header>
<main>
<table>
<thead><tr><th>Severity</th><th>Module</th><th>Title</th><th>Detail</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
</main>
<script>
const c=JSON.parse('{counts_json}');
document.getElementById('counts').innerHTML=Object.entries(c).map(([k,v])=>
  `<span><b>${{k}}</b>: ${{v}}</span>`).join('');
</script>
</body></html>
"""
