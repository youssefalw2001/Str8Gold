"""GraphQL introspection with Clairvoyance-style fallback.

Two paths:
  1. Full introspection query (`__schema { types { ... } }`) — server may
     or may not have it enabled.
  2. Field-suggestion attack: send malformed queries; parse the "Did you
     mean X?" error messages that most GraphQL servers still emit even
     when full introspection is off. Enumerate root fields, then recurse
     one level to enumerate field arguments.
"""
from __future__ import annotations

import asyncio
import re
import string
from dataclasses import dataclass, field
from typing import Any

import aiohttp

INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types { name kind description
      fields(includeDeprecated: true) {
        name description
        args { name description type { kind name ofType { kind name } } defaultValue }
        type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
      }
      inputFields { name description type { kind name ofType { kind name } } defaultValue }
      enumValues { name }
    }
  }
}
""".strip()


@dataclass
class Schema:
    query_type: str | None = None
    mutation_type: str | None = None
    types: dict[str, dict] = field(default_factory=dict)   # name -> full type

    def field_names(self, type_name: str) -> list[str]:
        t = self.types.get(type_name) or {}
        return [f["name"] for f in (t.get("fields") or [])]


async def introspect(
    session: aiohttp.ClientSession, endpoint: str,
    headers: dict[str, str] | None = None,
) -> Schema | None:
    """Full introspection. Returns None if disabled."""
    payload = {"query": INTROSPECTION_QUERY, "operationName": "IntrospectionQuery"}
    try:
        async with session.post(endpoint, json=payload, headers=headers or {}) as r:
            data = await r.json(content_type=None)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    schema_data = ((data.get("data") or {}).get("__schema") or {})
    if not schema_data:
        return None
    schema = Schema(
        query_type=(schema_data.get("queryType") or {}).get("name"),
        mutation_type=(schema_data.get("mutationType") or {}).get("name"),
    )
    for t in schema_data.get("types") or []:
        schema.types[t["name"]] = t
    return schema


# ---------------------------------------------------------------------------
# Clairvoyance-style enumeration when introspection is disabled
# ---------------------------------------------------------------------------

_SUGGESTION = re.compile(r"[Dd]id you mean [\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?")


async def enumerate_by_suggestion(
    session: aiohttp.ClientSession, endpoint: str,
    root: str = "query", max_iterations: int = 5,
    headers: dict[str, str] | None = None,
) -> set[str]:
    """Bombard the endpoint with malformed field probes. Servers with
    introspection disabled but suggestion enabled will leak field names
    via 'Did you mean X?' error hints."""
    discovered: set[str] = set()
    # First pass: probe common prefixes
    candidates = list(string.ascii_lowercase) + ["_", "get", "list", "create",
                                                    "update", "delete", "me"]
    for c in candidates:
        query = _wrap(root, f"{{ {c}nonexistentxyz }}")
        async with session.post(endpoint, json={"query": query}, headers=headers or {}) as r:
            try:
                data = await r.json(content_type=None)
            except Exception:
                continue
        for e in (data or {}).get("errors") or []:
            for m in _SUGGESTION.finditer(e.get("message", "")):
                discovered.add(m.group(1))

    # Iterative: probe each discovered field's own suggestions
    for _ in range(max_iterations):
        new_found: set[str] = set()
        for prefix in list(discovered):
            query = _wrap(root, f"{{ {prefix}zzz }}")
            try:
                async with session.post(endpoint, json={"query": query}, headers=headers or {}) as r:
                    data = await r.json(content_type=None)
            except Exception:
                continue
            for e in (data or {}).get("errors") or []:
                for m in _SUGGESTION.finditer(e.get("message", "")):
                    if m.group(1) not in discovered:
                        new_found.add(m.group(1))
        if not new_found:
            break
        discovered.update(new_found)
    return discovered


def _wrap(root: str, body: str) -> str:
    if root == "mutation":
        return f"mutation {body}"
    return body


def is_disabled(schema: Schema | None) -> bool:
    return schema is None or not schema.types


# Rank fields by "economic-abuse likelihood" based on name heuristics.
ECONOMIC_KEYWORDS = ("redeem", "apply", "claim", "grant", "credit", "refund",
                     "upgrade", "activate", "reset", "createPromo", "issue",
                     "mint", "airdrop", "transfer", "withdraw", "deposit",
                     "referral", "invite", "coupon", "voucher", "giftCard",
                     "sendPassword", "changePassword", "sendMagic", "impersonate",
                     "elevate", "assumeRole", "makeAdmin")


def rank_mutations(schema: Schema) -> list[str]:
    mutation_type = schema.mutation_type
    if not mutation_type:
        return []
    ranked: list[tuple[int, str]] = []
    for name in schema.field_names(mutation_type):
        score = sum(1 for k in ECONOMIC_KEYWORDS if k.lower() in name.lower())
        if score:
            ranked.append((score, name))
    ranked.sort(reverse=True)
    return [n for _, n in ranked]
