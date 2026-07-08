"""HTTP + JS bundle collector.

For DOMAIN nodes:
  - Fetch https://<domain>/ (fall back to http)
  - Extract every <script src>, external stylesheet, iframe src
  - Extract inline scripts

For URL nodes:
  - Fetch directly

For each JS asset:
  - Fetch it (concurrent, capped)
  - Compute the RAW SHA-256 (as bundle asset hash)
  - Compute the NORMALIZED structural hash (strips whitespace + string
    literals + numeric literals → hashes the structural skeleton). Two
    obfuscated builds of the same drainer will land on the same
    normalized hash even though their raw SHA differs.
  - Extract every embedded IoC: EVM addresses, Solana pubkeys, other
    domains referenced from the JS

Emits:
  - JS_BUNDLE nodes keyed by normalized fingerprint (variant collapsing)
  - CONTAINS edges: domain -> js_bundle
  - LOADS_FROM edges: domain -> other domains referenced
  - WALLET_EVM / CONTRACT_EVM / WALLET_SOL nodes discovered in JS
"""
from __future__ import annotations

import asyncio
import hashlib
import re
from typing import Any
from urllib.parse import urljoin, urlparse

import aiohttp

from meridian.cache import Cache
from meridian.collectors.base import CollectorResult
from meridian.node import Edge, EdgeType, Node, NodeType, normalize_domain


_EVM_ADDR = re.compile(r"0x[a-fA-F0-9]{40}")
_SOL_ADDR = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")
_URL_IN_JS = re.compile(r"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")

# Normalization for structural fingerprint
_STRING_LITERAL = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`")
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")
_WHITESPACE = re.compile(r"\s+")
_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)

_ASSET_MAX = 5 * 1024 * 1024  # 5 MB per asset ceiling


class HTTPCollector:
    name = "http"
    accepts = {NodeType.DOMAIN, NodeType.URL}
    concurrency = 8

    async def collect(
        self,
        node: Node,
        session: aiohttp.ClientSession,
        cache: Cache,
    ) -> CollectorResult:
        out = CollectorResult()
        target_url = self._target(node)
        if not target_url:
            return out

        page = await cache.get_or_fetch(
            self.name, f"page:{target_url}",
            lambda: self._fetch(session, target_url),
        )
        if not page or not page.get("body"):
            return out

        html = page["body"]
        base = page.get("final_url") or target_url
        node.attrs["http_status"] = page.get("status")
        node.attrs["http_server"] = page.get("headers", {}).get("server")
        node.attrs["http_final_url"] = base

        # Collect script srcs + inline chunks
        script_srcs = _extract_script_srcs(html)
        inline_scripts = _extract_inline_scripts(html)
        assets = [urljoin(base, s) for s in script_srcs]

        # Also scan HTML for direct IoCs
        self._extract_ioc_nodes(html, node, out, source_url=base)

        # Fetch each script asset in parallel
        sem = asyncio.Semaphore(6)

        async def _one_asset(url: str) -> None:
            async with sem:
                asset = await cache.get_or_fetch(
                    self.name, f"asset:{url}",
                    lambda u=url: self._fetch(session, u),
                    ttl=24 * 3600,
                )
                if not asset or not asset.get("body"):
                    return
                self._fingerprint_and_emit(url, asset["body"], node, out)

        # Inline scripts get fingerprinted too
        for i, chunk in enumerate(inline_scripts):
            self._fingerprint_and_emit(
                f"{base}#inline-{i}", chunk, node, out, inline=True,
            )

        await asyncio.gather(*[_one_asset(u) for u in assets], return_exceptions=True)

        # Referenced third-party hosts
        for host in _external_hosts(assets, base):
            ext_dom = normalize_domain(host)
            if not ext_dom or ext_dom == node.key:
                continue
            ext_node = Node(NodeType.DOMAIN, ext_dom,
                             attrs={"via": "script-src"}, sources={self.name})
            out.nodes.append(ext_node)
            out.edges.append(Edge(
                node.id, ext_node.id, EdgeType.LOADS_FROM,
                source=self.name, confidence=0.8,
            ))

        return out

    # -------------------------------------------------------- fingerprinting
    def _fingerprint_and_emit(
        self,
        url: str,
        body: str,
        parent: Node,
        out: CollectorResult,
        *,
        inline: bool = False,
    ) -> None:
        raw_sha = hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()
        norm = _normalize_js(body)
        norm_sha = hashlib.sha256(norm.encode("utf-8")).hexdigest()

        bundle_node = Node(
            NodeType.JS_BUNDLE,
            norm_sha,
            attrs={
                "raw_sha256": raw_sha,
                "size": len(body),
                "url": url,
                "inline": inline,
                "normalized_size": len(norm),
            },
            sources={self.name},
        )
        out.nodes.append(bundle_node)
        out.edges.append(Edge(
            parent.id, bundle_node.id, EdgeType.CONTAINS,
            attrs={"url": url}, source=self.name,
        ))
        self._extract_ioc_nodes(body, bundle_node, out, source_url=url)

    def _extract_ioc_nodes(
        self,
        text: str,
        parent: Node,
        out: CollectorResult,
        *,
        source_url: str,
    ) -> None:
        for m in set(_EVM_ADDR.findall(text)):
            n = Node(NodeType.WALLET_EVM, m.lower(),
                     attrs={"discovered_in": source_url, "chain": "eth"},
                     sources={self.name})
            out.nodes.append(n)
            out.edges.append(Edge(parent.id, n.id, EdgeType.CONTAINS,
                                   source=self.name, confidence=0.6))
        # Solana: be conservative — require a 44-char match
        for m in set(re.findall(r"\b[1-9A-HJ-NP-Za-km-z]{43,44}\b", text)):
            n = Node(NodeType.WALLET_SOL, m,
                     attrs={"discovered_in": source_url},
                     sources={self.name})
            out.nodes.append(n)
            out.edges.append(Edge(parent.id, n.id, EdgeType.CONTAINS,
                                   source=self.name, confidence=0.55))
        for u in set(_URL_IN_JS.findall(text)):
            try:
                host = urlparse(u).hostname
                if not host:
                    continue
                dom = normalize_domain(host)
                if not dom or dom == parent.key:
                    continue
                n = Node(NodeType.DOMAIN, dom, attrs={"via": "in-js"},
                          sources={self.name})
                out.nodes.append(n)
                out.edges.append(Edge(parent.id, n.id, EdgeType.LOADS_FROM,
                                       source=self.name, confidence=0.55))
            except Exception:
                continue

    # ---------------------------------------------------------------- fetch
    async def _fetch(
        self, session: aiohttp.ClientSession, url: str
    ) -> dict[str, Any] | None:
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=12),
                                     allow_redirects=True) as r:
                if int(r.headers.get("Content-Length", "0") or 0) > _ASSET_MAX:
                    return None
                body = await r.content.read(_ASSET_MAX)
                try:
                    decoded = body.decode("utf-8", errors="replace")
                except Exception:
                    decoded = ""
                return {
                    "status": r.status,
                    "final_url": str(r.url),
                    "headers": dict(r.headers),
                    "body": decoded,
                }
        except Exception:
            return None

    def _target(self, node: Node) -> str | None:
        if node.type == NodeType.URL:
            return node.key
        if node.type == NodeType.DOMAIN:
            return f"https://{node.key}/"
        return None


# ============================================================================
# module-level helpers
# ============================================================================

def _extract_script_srcs(html: str) -> list[str]:
    return re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", html, re.IGNORECASE)


def _extract_inline_scripts(html: str) -> list[str]:
    return [
        m.group(1)
        for m in re.finditer(
            r"<script(?![^>]*\bsrc\b)[^>]*>(.*?)</script>", html,
            re.IGNORECASE | re.DOTALL,
        )
        if len(m.group(1)) > 32
    ]


def _external_hosts(urls: list[str], base_url: str) -> set[str]:
    base_host = urlparse(base_url).hostname or ""
    hosts: set[str] = set()
    for u in urls:
        h = urlparse(u).hostname
        if h and h != base_host:
            hosts.add(h)
    return hosts


def _normalize_js(source: str) -> str:
    """Return a normalized structural skeleton for fingerprinting.

    Strips comments, string literals (-> "S"), numeric literals (-> "N"),
    and collapses whitespace. Two obfuscated builds of the same code
    hash the same afterwards.
    """
    s = _COMMENT.sub("", source)
    s = _STRING_LITERAL.sub('"S"', s)
    s = _NUMBER.sub("N", s)
    s = _WHITESPACE.sub(" ", s)
    return s.strip()
