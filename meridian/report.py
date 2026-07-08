"""Report emitters.

- JSON: full graph dump + campaigns + stats
- HTML: single-file interactive view with a force-directed graph rendered
  via vis-network (CDN, no build step).
- Mermaid: markdown-embeddable diagram of top campaigns
- Cypher: Neo4j import script for deep analysis
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from meridian.graph import CampaignGraph
from meridian.node import EdgeType, NodeType
from meridian.scoring import CampaignScore


NODE_COLORS = {
    NodeType.DOMAIN.value: "#4f9eff",
    NodeType.URL.value: "#4f9eff",
    NodeType.IP.value: "#7f7fff",
    NodeType.TLS_CERT.value: "#ffcc00",
    NodeType.WHOIS_REGISTRANT.value: "#ff8b3d",
    NodeType.WALLET_EVM.value: "#00d67a",
    NodeType.WALLET_SOL.value: "#00b39a",
    NodeType.CONTRACT_EVM.value: "#ff3d5c",
    NodeType.CONTRACT_SOL.value: "#ff5d7c",
    NodeType.JS_BUNDLE.value: "#c78bff",
    NodeType.FILE_HASH.value: "#c0c0c0",
    NodeType.ASN.value: "#a0a0a0",
    NodeType.CAMPAIGN.value: "#ffee55",
}


def to_json(graph: CampaignGraph, campaigns: list[CampaignScore],
            path: str | Path) -> Path:
    payload = graph.to_dict()
    payload["campaigns"] = [
        {
            "id": c.campaign_id, "size": c.size,
            "type_diversity": c.type_diversity, "score": c.score,
            "label": c.label, "members": c.members,
        }
        for c in campaigns
    ]
    p = Path(path)
    p.write_text(json.dumps(payload, indent=2, default=str))
    return p


def to_mermaid(graph: CampaignGraph, campaigns: list[CampaignScore],
               max_edges: int = 80) -> str:
    lines = ["```mermaid", "graph LR"]
    edges = list(graph.edges())[:max_edges]
    ids: set = set()
    for e in edges:
        ids.add(e.src)
        ids.add(e.dst)
    for key in ids:
        n = graph.get_node(key)
        if not n:
            continue
        safe_id = _mid(str(key))
        label = f"{n.type.value}<br/>{n.key[:32]}"
        lines.append(f'  {safe_id}["{label}"]')
    for e in edges:
        src = _mid(str(e.src))
        dst = _mid(str(e.dst))
        lines.append(f"  {src} -->|{e.type.value}| {dst}")
    lines.append("```")
    return "\n".join(lines)


def to_cypher(graph: CampaignGraph, path: str | Path) -> Path:
    lines: list[str] = []
    for n in graph.nodes():
        props = ", ".join(f"{k}: {json.dumps(v, default=str)}"
                            for k, v in n.attrs.items() if _cypher_safe(v))
        lines.append(
            f"MERGE (n:{_label_of(n.type.value)} "
            f'{{id: "{str(n.id)}", key: "{_escape(n.key)}"'
            + (f", {props}" if props else "")
            + "});"
        )
    for e in graph.edges():
        lines.append(
            f'MATCH (a {{id: "{str(e.src)}"}}), (b {{id: "{str(e.dst)}"}}) '
            f"MERGE (a)-[:{e.type.value.upper()} "
            f"{{confidence: {e.confidence}}}]->(b);"
        )
    p = Path(path)
    p.write_text("\n".join(lines))
    return p


def to_html(
    graph: CampaignGraph,
    campaigns: list[CampaignScore],
    path: str | Path,
    title: str = "Meridian — Campaign Graph",
) -> Path:
    nodes = []
    for n in graph.nodes():
        color = NODE_COLORS.get(n.type.value, "#888")
        label = f"{n.type.value}\n{n.key[:36]}"
        nodes.append({
            "id": str(n.id),
            "label": label,
            "color": color,
            "title": _tooltip(n),
            "shape": "dot",
            "size": 30 if n.type == NodeType.CAMPAIGN else 16,
        })
    edges = []
    for e in graph.edges():
        edges.append({
            "from": str(e.src),
            "to": str(e.dst),
            "label": e.type.value,
            "arrows": "to",
            "color": {"opacity": max(0.25, e.confidence)},
            "font": {"size": 8, "color": "#666"},
        })

    camp_rows = "".join(
        f'<tr><td>{c.campaign_id}</td><td>{c.label}</td>'
        f'<td>{c.size}</td><td>{c.type_diversity}</td>'
        f'<td>{c.score:.2f}</td></tr>'
        for c in campaigns
    )

    html = _HTML_TEMPLATE.format(
        title=title,
        nodes_json=json.dumps(nodes),
        edges_json=json.dumps(edges),
        stats=json.dumps(graph.to_dict()["stats"], indent=2),
        campaign_rows=camp_rows or '<tr><td colspan="5">no campaigns detected</td></tr>',
    )
    p = Path(path)
    p.write_text(html)
    return p


# ------------------------------------------------------------- helpers
def _mid(s: str) -> str:
    return "n_" + "".join(ch if ch.isalnum() else "_" for ch in s)[:40]


def _label_of(t: str) -> str:
    return t.replace(":", "_").replace("-", "_").capitalize()


def _cypher_safe(v) -> bool:
    return isinstance(v, (str, int, float, bool))


def _escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _tooltip(n) -> str:
    parts = [f"<b>{n.type.value}</b>", f"key: {n.key}"]
    for k, v in list(n.attrs.items())[:10]:
        parts.append(f"{k}: {str(v)[:80]}")
    parts.append(f"sources: {', '.join(sorted(n.sources))}")
    return "<br/>".join(parts)


_HTML_TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"/>
<title>{title}</title>
<script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
<style>
  body{{margin:0;font-family:system-ui,sans-serif;background:#0b0d10;color:#dcdcdc}}
  header{{padding:12px 20px;background:#111418;border-bottom:1px solid #1f242c}}
  h1{{margin:0;font-size:18px}}
  #wrap{{display:flex;height:calc(100vh - 52px)}}
  #graph{{flex:1;background:#0b0d10;border-right:1px solid #1f242c}}
  #side{{width:420px;padding:14px 18px;overflow:auto;font-size:13px}}
  table{{width:100%;border-collapse:collapse;font-size:12px;margin-top:6px}}
  th,td{{padding:6px 8px;text-align:left;border-bottom:1px solid #1f242c}}
  th{{color:#8ea3b8;font-weight:600}}
  pre{{background:#111418;padding:10px;border-radius:6px;font-size:11px;overflow:auto}}
  h2{{font-size:14px;color:#8ea3b8;margin:16px 0 6px}}
</style></head>
<body>
<header><h1>{title}</h1></header>
<div id="wrap">
  <div id="graph"></div>
  <div id="side">
    <h2>Campaigns</h2>
    <table>
      <thead><tr><th>ID</th><th>Label</th><th>Size</th><th>Types</th><th>Score</th></tr></thead>
      <tbody>{campaign_rows}</tbody>
    </table>
    <h2>Stats</h2>
    <pre>{stats}</pre>
  </div>
</div>
<script>
const nodes = new vis.DataSet({nodes_json});
const edges = new vis.DataSet({edges_json});
const container = document.getElementById('graph');
const data = {{nodes, edges}};
const options = {{
  physics: {{stabilization: {{iterations: 250}}, barnesHut: {{gravitationalConstant: -20000}}}},
  nodes: {{font: {{color:'#dcdcdc', size:10}}, borderWidth:0}},
  edges: {{smooth: {{type:'dynamic'}}, color: {{color:'#3d444c'}}, width:1}},
  interaction: {{hover:true, tooltipDelay:120}}
}};
new vis.Network(container, data, options);
</script>
</body></html>
"""
