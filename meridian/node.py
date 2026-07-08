"""Node + Edge data model and IoC parsing.

Nodes are identity-merged by (type, key). Same physical entity discovered
via different surfaces resolves to the same node. This is what turns a
pile of lookups into a coherent campaign graph.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse

import tldextract


class NodeType(str, Enum):
    DOMAIN = "domain"
    URL = "url"
    IP = "ip"
    TLS_CERT = "tls_cert"
    WHOIS_REGISTRANT = "whois_registrant"
    WALLET_EVM = "wallet:evm"
    WALLET_SOL = "wallet:sol"
    CONTRACT_EVM = "contract:evm"
    CONTRACT_SOL = "contract:sol"
    JS_BUNDLE = "js_bundle"
    FILE_HASH = "file_hash"
    ASN = "asn"
    CAMPAIGN = "campaign"


class EdgeType(str, Enum):
    RESOLVES_TO = "resolves_to"
    CERTIFIED_BY = "certified_by"
    REGISTERED_BY = "registered_by"
    HOSTS = "hosts"
    CONTAINS = "contains"
    DEPLOYED_BY = "deployed_by"
    FUNDED_BY = "funded_by"
    SENDS_TO = "sends_to"
    SIMILAR_TO = "similar_to"
    CO_DEPLOYED_WITH = "co_deployed_with"
    REDIRECTS_TO = "redirects_to"
    LOADS_FROM = "loads_from"
    BELONGS_TO = "belongs_to"


@dataclass(frozen=True)
class NodeKey:
    """Identity of a node — used for merging across discovery paths."""
    type: NodeType
    key: str

    def __str__(self) -> str:
        return f"{self.type.value}:{self.key}"


@dataclass
class Node:
    type: NodeType
    key: str
    attrs: dict[str, Any] = field(default_factory=dict)
    sources: set[str] = field(default_factory=set)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    @property
    def id(self) -> NodeKey:
        return NodeKey(self.type, self.key.lower() if self._case_insensitive() else self.key)

    def _case_insensitive(self) -> bool:
        return self.type in {
            NodeType.DOMAIN,
            NodeType.WALLET_EVM,
            NodeType.CONTRACT_EVM,
            NodeType.IP,
        }

    def merge(self, other: "Node") -> None:
        for k, v in other.attrs.items():
            if k not in self.attrs:
                self.attrs[k] = v
            elif isinstance(self.attrs[k], list) and isinstance(v, list):
                seen = set(map(str, self.attrs[k]))
                self.attrs[k].extend(x for x in v if str(x) not in seen)
        self.sources.update(other.sources)
        self.first_seen = min(self.first_seen, other.first_seen)
        self.last_seen = max(self.last_seen, other.last_seen)


@dataclass
class Edge:
    src: NodeKey
    dst: NodeKey
    type: EdgeType
    attrs: dict[str, Any] = field(default_factory=dict)
    source: str = ""
    confidence: float = 1.0

    @property
    def id(self) -> tuple:
        return (self.src, self.dst, self.type)


# ---------------------------------------------------------------------------
# IoC parsing — turn a string into a typed Node.
# ---------------------------------------------------------------------------

_EVM_ADDR = re.compile(r"^0x[a-fA-F0-9]{40}$")
_SOL_ADDR = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
_HEX_HASH = re.compile(r"^[a-fA-F0-9]{40,64}$")
_IP_V4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_JS_BUNDLE = re.compile(r"^js:([a-fA-F0-9]{16,64})$")


def parse_ioc(raw: str, chain_hint: str | None = None) -> Node:
    """Parse a raw IoC string into a typed Node.

    Order matters: URLs first, then explicit prefixes, then addresses, then
    fall back to domain.
    """
    s = raw.strip()
    if not s:
        raise ValueError("empty IoC")

    # Explicit prefix override
    if s.startswith("js:"):
        m = _JS_BUNDLE.match(s)
        if not m:
            raise ValueError(f"malformed js bundle IoC: {s}")
        return Node(NodeType.JS_BUNDLE, m.group(1).lower(), sources={"seed"})

    if s.startswith(("http://", "https://")):
        p = urlparse(s)
        host = p.hostname or ""
        return Node(NodeType.URL, s, attrs={"host": host, "scheme": p.scheme, "path": p.path},
                    sources={"seed"})

    if _EVM_ADDR.match(s):
        # Default EVM guess: contract vs wallet is determined later on-chain.
        # Callers can override via chain_hint like "contract:polygon".
        nt = NodeType.CONTRACT_EVM if chain_hint and chain_hint.startswith("contract") else NodeType.WALLET_EVM
        chain = _chain_from_hint(chain_hint) or "eth"
        return Node(nt, s.lower(), attrs={"chain": chain}, sources={"seed"})

    if _IP_V4.match(s):
        return Node(NodeType.IP, s, sources={"seed"})

    if _HEX_HASH.match(s):
        return Node(NodeType.FILE_HASH, s.lower(), sources={"seed"})

    if _SOL_ADDR.match(s):
        # Solana: 32-44 base58 chars. Contract vs wallet resolved on-chain.
        nt = NodeType.CONTRACT_SOL if chain_hint and "contract" in chain_hint else NodeType.WALLET_SOL
        return Node(nt, s, sources={"seed"})

    # Fallback: assume it's a domain-like string
    ext = tldextract.extract(s)
    if ext.registered_domain:
        return Node(NodeType.DOMAIN, ext.registered_domain.lower(),
                    attrs={"fqdn": s.lower()}, sources={"seed"})

    # Second fallback: string looks like a domain (dots + valid chars).
    # Handles internal domains, reserved TLDs (.local, .example), and any
    # TLD not yet in the Public Suffix List.
    if re.match(r"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
                 r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+$", s):
        return Node(NodeType.DOMAIN, s.lower(),
                    attrs={"fqdn": s.lower(), "psl_miss": True},
                    sources={"seed"})

    raise ValueError(f"cannot classify IoC: {s}")


def _chain_from_hint(hint: str | None) -> str | None:
    if not hint or ":" not in hint:
        return None
    return hint.split(":", 1)[1]


def normalize_domain(raw: str) -> str:
    ext = tldextract.extract(raw)
    return ext.registered_domain.lower() if ext.registered_domain else raw.lower()


def fqdn_of(raw: str) -> str:
    return raw.strip().rstrip(".").lower()
