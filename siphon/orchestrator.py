"""siphon orchestrator."""
from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urljoin

import aiohttp

from commonkit.report import Finding, Report, Severity
from siphon import attacks, introspect

log = logging.getLogger("siphon.orchestrator")


COMMON_GRAPHQL_PATHS = [
    "/graphql", "/api/graphql", "/query", "/api/query",
    "/graphiql", "/gql", "/v1/graphql", "/v2/graphql",
    "/index.php?graphql", "/api/v1/graphql",
]


async def discover(session: aiohttp.ClientSession, base_url: str) -> list[str]:
    """Probe common paths for a working GraphQL endpoint."""
    hits: list[str] = []
    for p in COMMON_GRAPHQL_PATHS:
        url = urljoin(base_url, p)
        try:
            async with session.post(
                url, json={"query": "{ __typename }"},
                timeout=aiohttp.ClientTimeout(total=8),
            ) as r:
                body = await r.text(errors="replace")
                if r.status < 500 and (
                    "__typename" in body or "errors" in body or
                    '"data"' in body
                ):
                    hits.append(url)
        except Exception:
            continue
    return hits


async def run(
    session: aiohttp.ClientSession, endpoint: str,
    auth_headers: dict[str, str] | None = None,
    alias_count: int = 100,
    depth: int = 20,
    max_mutations: int = 6,
) -> Report:
    report = Report(tool="siphon", target=endpoint)
    auth_headers = dict(auth_headers or {})

    # 1. Introspection
    schema = await introspect.introspect(session, endpoint, auth_headers)
    if schema:
        report.add(Finding(
            tool="siphon", module="introspection",
            severity=Severity.MEDIUM, target=endpoint,
            title="GraphQL introspection enabled in production",
            evidence={
                "types_count": len(schema.types),
                "mutation_root": schema.mutation_type,
                "query_root": schema.query_type,
            },
            remediation="Disable introspection in production or gate it behind auth.",
        ))
        target_mutations = introspect.rank_mutations(schema)[:max_mutations]
    else:
        # Try suggestion-based enumeration
        discovered = await introspect.enumerate_by_suggestion(
            session, endpoint, root="mutation", headers=auth_headers,
        )
        if discovered:
            report.add(Finding(
                tool="siphon", module="introspection",
                severity=Severity.HIGH, target=endpoint,
                title=f"Field names leaked via error suggestions ({len(discovered)} fields)",
                evidence={"sample_fields": sorted(discovered)[:20]},
                remediation="Disable 'Did you mean' suggestions in production; introspection-disabled without this is meaningless.",
            ))
            target_mutations = [
                d for d in discovered
                if any(k in d.lower() for k in introspect.ECONOMIC_KEYWORDS)
            ][:max_mutations]
        else:
            target_mutations = []

    report.stats["target_mutations"] = target_mutations

    # 2. CSRF probe via GET
    csrf_query = attacks.csrf_probe("__typename", "")["query"]
    try:
        async with session.get(endpoint, params={"query": csrf_query}) as r:
            if r.status == 200:
                body = await r.text()
                if '"data"' in body:
                    report.add(Finding(
                        tool="siphon", module="csrf",
                        severity=Severity.HIGH, target=endpoint,
                        title="GraphQL endpoint accepts operations via GET",
                        evidence={"status": r.status, "body_prefix": body[:200]},
                        reproduction=f"curl '{endpoint}?query={csrf_query}'",
                        remediation="Reject GET for state-changing GraphQL operations; require POST with CSRF token or SameSite cookie.",
                    ))
    except Exception:
        pass

    # 3. Depth bomb
    bomb_query = attacks.depth_bomb("children", depth=depth)
    est_cost = attacks.cost_estimate(bomb_query)
    try:
        async with session.post(
            endpoint, json={"query": bomb_query}, headers=auth_headers,
            timeout=aiohttp.ClientTimeout(total=8),
        ) as r:
            body = await r.text(errors="replace")
            if r.status < 400 and "errors" not in body:
                report.add(Finding(
                    tool="siphon", module="depth",
                    severity=Severity.HIGH, target=endpoint,
                    title=f"Depth-{depth} query accepted (no depth limit)",
                    evidence={"est_cost": est_cost, "status": r.status,
                              "body_prefix": body[:400]},
                    remediation="Enforce a query depth limit (e.g. graphql-depth-limit) and a cost cap.",
                ))
            elif "errors" in body and any(
                k in body.lower() for k in ("timeout", "too complex", "deep")
            ):
                # Server complained — depth limit is on, good
                pass
    except Exception:
        pass

    # 4. Alias flood + array batching against each candidate mutation
    for name in target_mutations:
        args = _fake_args_for(name)
        alias_query = attacks.alias_flood(name, args, aliases=alias_count)
        try:
            async with session.post(
                endpoint, json={"query": alias_query}, headers=auth_headers,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as r:
                body = await r.text(errors="replace")
                success = _count_alias_successes(body)
                if success > 1:
                    report.add(Finding(
                        tool="siphon", module="alias_flood",
                        severity=Severity.CRITICAL if success >= alias_count // 2 else Severity.HIGH,
                        target=endpoint,
                        title=f"Alias flood succeeded on '{name}' ({success}/{alias_count} succeeded)",
                        evidence={"field": name, "aliases_sent": alias_count,
                                  "aliases_ok": success, "status": r.status,
                                  "body_prefix": body[:400]},
                        reproduction=(
                            f"curl -X POST '{endpoint}' -H 'Content-Type: application/json' "
                            f"-d '{{\"query\":\"mutation {{ a1:{name}({args}) a2:{name}({args}) ... }}\"}}'"
                        ),
                        remediation="Rate-limit by alias count (mutation-count-per-request), not just per-HTTP-request. Reject requests with > N aliases of the same field.",
                    ))
        except Exception:
            continue

        # Array batching
        batch = attacks.json_batch(
            [{"query": f"mutation {{ {name}({args}) {{ __typename }} }}"}
             for _ in range(alias_count)]
        )
        try:
            async with session.post(
                endpoint, json=batch, headers=auth_headers,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as r:
                body = await r.text(errors="replace")
                if r.status < 400 and _looks_batched_ok(body):
                    report.add(Finding(
                        tool="siphon", module="array_batch",
                        severity=Severity.HIGH, target=endpoint,
                        title=f"Array batching accepted on '{name}' ({alias_count} operations in one request)",
                        evidence={"field": name, "batch_size": alias_count,
                                  "status": r.status},
                        remediation="Disable JSON-array batching or count each batch item toward the rate limit.",
                    ))
        except Exception:
            continue

        # Field auth diff — send WITHOUT auth headers
        unauth_query = attacks.unauth_probe(name, args)
        try:
            async with session.post(
                endpoint, json={"query": unauth_query}, headers={},
                timeout=aiohttp.ClientTimeout(total=8),
            ) as r:
                body = await r.text(errors="replace")
                if r.status == 200 and '"data"' in body and \
                   name in body and "errors" not in body:
                    report.add(Finding(
                        tool="siphon", module="field_auth",
                        severity=Severity.CRITICAL, target=endpoint,
                        title=f"Mutation '{name}' does not require auth",
                        evidence={"field": name, "status": r.status,
                                  "body_prefix": body[:400]},
                        remediation="Apply the auth directive/middleware to every mutation, not per-resolver.",
                    ))
        except Exception:
            continue

    return report


def _fake_args_for(field_name: str) -> str:
    """Emit dummy args for a mutation probe. Servers will still tell us if
    the field exists and what args it wants."""
    return 'code: "SIPHON", id: "1", input: {value: 1}'


_ALIAS_KEY_RX = None  # cache for regex

def _count_alias_successes(body: str) -> int:
    """Roughly count how many aliases returned data (not errors)."""
    try:
        j = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return 0
    data = (j or {}).get("data") or {}
    if not isinstance(data, dict):
        return 0
    return sum(1 for k, v in data.items() if v is not None)


def _looks_batched_ok(body: str) -> bool:
    try:
        j = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return False
    if isinstance(j, list) and any(
        isinstance(x, dict) and x.get("data") for x in j
    ):
        return True
    return False
