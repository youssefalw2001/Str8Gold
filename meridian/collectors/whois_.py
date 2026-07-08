"""WHOIS collector.

For each DOMAIN node, look up WHOIS. Emits:
  - WHOIS_REGISTRANT node keyed by (registrant_email | registrant_org | registrar)
  - REGISTERED_BY edge domain -> registrant
  - Attributes attached: created_date, expiration, registrar, nameservers
  - Nameservers backfed as DOMAIN nodes with HOSTS edges

The registrant node is the pivot point: two domains registered by the
same email 3 months apart under the same registrar cluster together as a
campaign.
"""
from __future__ import annotations

import asyncio
from typing import Any

import aiohttp

from meridian.cache import Cache
from meridian.collectors.base import CollectorResult
from meridian.node import Edge, EdgeType, Node, NodeType, normalize_domain

try:
    import whois as _whois
    _WHOIS_OK = True
except ImportError:
    _WHOIS_OK = False


class WhoisCollector:
    name = "whois"
    accepts = {NodeType.DOMAIN}
    concurrency = 4

    async def collect(
        self,
        node: Node,
        session: aiohttp.ClientSession,
        cache: Cache,
    ) -> CollectorResult:
        out = CollectorResult()
        if not _WHOIS_OK:
            return out
        record = await cache.get_or_fetch(
            self.name, f"whois:{node.key}",
            lambda: asyncio.to_thread(self._lookup, node.key)
        )
        if not record:
            return out

        node.attrs.update({
            "whois_registrar": record.get("registrar"),
            "whois_created": record.get("created"),
            "whois_expires": record.get("expires"),
            "whois_country": record.get("country"),
        })

        # Build registrant identity node
        identity = self._identity_key(record)
        if identity:
            reg_node = Node(
                NodeType.WHOIS_REGISTRANT,
                identity,
                attrs={
                    "email": record.get("email"),
                    "org": record.get("org"),
                    "registrar": record.get("registrar"),
                    "country": record.get("country"),
                },
                sources={self.name},
            )
            out.nodes.append(reg_node)
            out.edges.append(Edge(
                node.id, reg_node.id, EdgeType.REGISTERED_BY,
                attrs={"created": record.get("created")},
                source=self.name, confidence=0.9,
            ))

        # Nameserver bridge
        for ns in record.get("nameservers") or []:
            ns_dom = normalize_domain(ns)
            if ns_dom and ns_dom != node.key:
                ns_node = Node(NodeType.DOMAIN, ns_dom,
                                attrs={"role": "ns"}, sources={self.name})
                out.nodes.append(ns_node)
                out.edges.append(Edge(
                    node.id, ns_node.id, EdgeType.HOSTS,
                    attrs={"role": "ns"}, source=self.name, confidence=0.6,
                ))
        return out

    def _lookup(self, domain: str) -> dict[str, Any] | None:
        try:
            w = _whois.whois(domain)
            if not w or not w.domain_name:
                return None
            return {
                "registrar": _first(w.registrar),
                "created": _iso(_first(w.creation_date)),
                "expires": _iso(_first(w.expiration_date)),
                "email": _first(w.emails),
                "org": _first(getattr(w, "org", None)),
                "country": _first(getattr(w, "country", None)),
                "nameservers": list({str(n).lower() for n in (w.name_servers or [])}),
            }
        except Exception:
            return None

    def _identity_key(self, record: dict[str, Any]) -> str | None:
        # Prefer email, fall back to org, fall back to registrar+country
        for k in ("email", "org"):
            v = record.get(k)
            if v:
                return f"{k}:{str(v).lower()}"
        registrar = record.get("registrar")
        country = record.get("country")
        if registrar:
            return f"registrar:{str(registrar).lower()}@{country or 'unknown'}"
        return None


def _first(v: Any) -> Any:
    if isinstance(v, (list, tuple, set)):
        for item in v:
            if item:
                return item
        return None
    return v


def _iso(v: Any) -> str | None:
    try:
        return v.isoformat() if v and hasattr(v, "isoformat") else (str(v) if v else None)
    except Exception:
        return None
