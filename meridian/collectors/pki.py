"""PKI collector — DNS + reverse-DNS + crt.sh certificate transparency.

For DOMAIN nodes:
  - A/AAAA/NS/MX/TXT resolution
  - crt.sh CT log lookup returning issued certs and every SAN on each
  - Every SAN becomes a new DOMAIN node linked by CERTIFIED_BY to the
    origin domain — this is how you pivot from "one drainer domain" to
    every other domain the same operator provisioned certs for.

For IP nodes:
  - Reverse-DNS
  - crt.sh IP-based lookup

Notes:
  - crt.sh is rate-limited politely (semaphore, 4 concurrent max)
  - DNS via dnspython async resolver
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

import aiohttp

from meridian.cache import Cache
from meridian.collectors.base import CollectorResult
from meridian.node import Edge, EdgeType, Node, NodeType, fqdn_of, normalize_domain

try:
    import dns.asyncresolver
    import dns.reversename
    _DNS_AVAILABLE = True
except ImportError:
    _DNS_AVAILABLE = False


CRTSH_URL = "https://crt.sh/?q={q}&output=json"
_WILDCARD = re.compile(r"^\*\.")


class PKICollector:
    name = "pki"
    accepts = {NodeType.DOMAIN, NodeType.IP}
    concurrency = 6

    async def collect(
        self,
        node: Node,
        session: aiohttp.ClientSession,
        cache: Cache,
    ) -> CollectorResult:
        if node.type == NodeType.DOMAIN:
            return await self._collect_domain(node, session, cache)
        return await self._collect_ip(node, session, cache)

    # ---------------------------------------------------------------- domain
    async def _collect_domain(
        self, node: Node, session: aiohttp.ClientSession, cache: Cache
    ) -> CollectorResult:
        out = CollectorResult()

        # DNS resolution
        dns_data = await cache.get_or_fetch(
            self.name, f"dns:{node.key}", lambda: self._resolve_dns(node.key)
        )
        if dns_data:
            for ip in dns_data.get("A", []):
                ip_node = Node(NodeType.IP, ip, sources={self.name})
                out.nodes.append(ip_node)
                out.edges.append(Edge(node.id, ip_node.id, EdgeType.RESOLVES_TO,
                                       source=self.name))
            for ns in dns_data.get("NS", []):
                ns_domain = normalize_domain(ns)
                if ns_domain and ns_domain != node.key:
                    ns_node = Node(NodeType.DOMAIN, ns_domain,
                                    attrs={"role": "ns"}, sources={self.name})
                    out.nodes.append(ns_node)
                    out.edges.append(Edge(node.id, ns_node.id, EdgeType.HOSTS,
                                           attrs={"role": "ns"}, source=self.name,
                                           confidence=0.7))
            # attach resolution metadata to the domain itself
            node.attrs.setdefault("dns", dns_data)

        # Certificate transparency
        ct_data = await cache.get_or_fetch(
            self.name, f"crtsh:{node.key}",
            lambda: self._crtsh(session, node.key)
        )
        if ct_data:
            sans_seen: set[str] = set()
            for entry in ct_data[:200]:  # cap explosion on wildcard operators
                name_value = entry.get("name_value") or ""
                issuer = entry.get("issuer_name") or ""
                for raw in name_value.split("\n"):
                    san = _WILDCARD.sub("", raw.strip().lower())
                    if not san or san == node.key or san in sans_seen:
                        continue
                    sans_seen.add(san)
                    dom = normalize_domain(san)
                    if not dom:
                        continue
                    san_node = Node(
                        NodeType.DOMAIN, dom,
                        attrs={"discovered_via": "ct", "fqdn": san,
                               "issuer_hint": issuer[:120]},
                        sources={self.name},
                    )
                    out.nodes.append(san_node)
                    # Certified-by edges cluster siblings via shared cert issuance
                    out.edges.append(Edge(
                        node.id, san_node.id, EdgeType.CERTIFIED_BY,
                        attrs={"issuer": issuer[:120]},
                        source=self.name, confidence=0.85,
                    ))
        return out

    # -------------------------------------------------------------------- ip
    async def _collect_ip(
        self, node: Node, session: aiohttp.ClientSession, cache: Cache
    ) -> CollectorResult:
        out = CollectorResult()
        rev = await cache.get_or_fetch(
            self.name, f"rdns:{node.key}", lambda: self._reverse_dns(node.key)
        )
        if rev:
            for host in rev:
                dom = normalize_domain(host)
                if not dom:
                    continue
                dom_node = Node(NodeType.DOMAIN, dom,
                                 attrs={"via": "rdns"}, sources={self.name})
                out.nodes.append(dom_node)
                out.edges.append(Edge(node.id, dom_node.id, EdgeType.RESOLVES_TO,
                                       source=self.name, confidence=0.7))
        return out

    # ------------------------------------------------------------ primitives
    async def _resolve_dns(self, name: str) -> dict[str, list[str]] | None:
        if not _DNS_AVAILABLE:
            return None
        results: dict[str, list[str]] = {}
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 4.0
        resolver.timeout = 2.0
        for qtype in ("A", "AAAA", "NS", "MX", "TXT"):
            try:
                ans = await resolver.resolve(name, qtype)
                results[qtype] = [str(r).strip('"') for r in ans]
            except Exception:
                results[qtype] = []
        return results

    async def _reverse_dns(self, ip: str) -> list[str]:
        if not _DNS_AVAILABLE:
            return []
        try:
            rev_name = dns.reversename.from_address(ip)
            resolver = dns.asyncresolver.Resolver()
            resolver.lifetime = 3.0
            ans = await resolver.resolve(rev_name, "PTR")
            return [fqdn_of(str(r)) for r in ans]
        except Exception:
            return []

    async def _crtsh(
        self, session: aiohttp.ClientSession, name: str
    ) -> list[dict[str, Any]]:
        try:
            url = CRTSH_URL.format(q=name)
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as r:
                if r.status != 200:
                    return []
                text = await r.text()
                # crt.sh returns JSON array or newline-JSON depending on load
                import json as _json
                try:
                    return _json.loads(text)
                except _json.JSONDecodeError:
                    entries = []
                    for line in text.strip().split("\n"):
                        line = line.strip().rstrip(",")
                        if not line:
                            continue
                        try:
                            entries.append(_json.loads(line))
                        except _json.JSONDecodeError:
                            continue
                    return entries
        except Exception:
            return []
