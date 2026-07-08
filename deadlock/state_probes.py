"""State-machine probes for business flows.

A Flow is an ordered list of Steps (each a request template with a
`name`). deadlock produces attack sequences by:

  - SKIP: drop step N, run steps [0..N-1, N+1..end]
  - REWIND: after step N, replay step M where M < N (rewinding state)
  - REORDER: swap step N and N+1
  - DUPLICATE: run step N twice in the same sequence
  - PARALLEL_DUPLICATE: run step N with concurrency=K via racer

Each sequence returns a per-step response set. A detector checks
whether unexpected steps succeeded, i.e., whether the state machine
tolerated an out-of-band transition.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

import aiohttp


@dataclass
class Step:
    name: str
    method: str = "GET"
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None
    expect_status: int | None = None       # if set, non-match = state divergence
    expect_body_contains: str | None = None
    # Optional callback to mutate a request based on prior responses
    # (e.g. carry a session token from step 1 into step 2)
    prep: Callable[[list[dict]], None] | None = None


@dataclass
class SequenceResult:
    label: str
    steps_run: list[str]
    responses: list[dict]
    divergence: list[str] = field(default_factory=list)


async def execute(session: aiohttp.ClientSession, steps: list[Step]) -> SequenceResult:
    """Run a sequence of steps in order. Divergence is any step whose
    response doesn't match its expectation."""
    responses: list[dict] = []
    divergence: list[str] = []
    for s in steps:
        if s.prep:
            try:
                s.prep(responses)
            except Exception as e:
                divergence.append(f"prep failure on {s.name}: {e}")
        try:
            async with session.request(
                s.method, s.url, headers=s.headers, data=s.body,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as r:
                body = await r.text(errors="replace")
                snap = {
                    "step": s.name, "status": r.status,
                    "body": body[:8192], "length": len(body),
                }
                responses.append(snap)
                if s.expect_status is not None and r.status != s.expect_status:
                    divergence.append(
                        f"{s.name}: expected status {s.expect_status}, got {r.status}"
                    )
                if s.expect_body_contains and s.expect_body_contains not in body:
                    divergence.append(
                        f"{s.name}: body missing expected marker '{s.expect_body_contains[:40]}'"
                    )
        except Exception as e:
            snap = {"step": s.name, "status": 0, "body": str(e), "error": True}
            responses.append(snap)
            divergence.append(f"{s.name}: request error {e}")
    return SequenceResult(
        label="direct",
        steps_run=[s.name for s in steps],
        responses=responses,
        divergence=divergence,
    )


def variant_skip(flow: list[Step], skip_index: int) -> tuple[str, list[Step]]:
    label = f"skip_{flow[skip_index].name}"
    return label, [s for i, s in enumerate(flow) if i != skip_index]


def variant_reorder(flow: list[Step], i: int, j: int) -> tuple[str, list[Step]]:
    label = f"reorder_{flow[i].name}_before_{flow[j].name}"
    new_flow = list(flow)
    new_flow[i], new_flow[j] = new_flow[j], new_flow[i]
    return label, new_flow


def variant_rewind(flow: list[Step], from_idx: int, to_idx: int) -> tuple[str, list[Step]]:
    """After step from_idx, re-run step to_idx (to_idx < from_idx)."""
    label = f"rewind_after_{flow[from_idx].name}_to_{flow[to_idx].name}"
    new_flow = list(flow[: from_idx + 1]) + [flow[to_idx]] + list(flow[from_idx + 1:])
    return label, new_flow


def variant_duplicate(flow: list[Step], dup_index: int) -> tuple[str, list[Step]]:
    label = f"dup_{flow[dup_index].name}"
    new_flow = list(flow[: dup_index + 1]) + [flow[dup_index]] + list(flow[dup_index + 1:])
    return label, new_flow


def enumerate_variants(flow: list[Step]) -> list[tuple[str, list[Step]]]:
    variants: list[tuple[str, list[Step]]] = []
    n = len(flow)
    for i in range(n):
        variants.append(variant_skip(flow, i))
        variants.append(variant_duplicate(flow, i))
    for i in range(n - 1):
        variants.append(variant_reorder(flow, i, i + 1))
    for i in range(2, n):
        for j in range(i):
            variants.append(variant_rewind(flow, i, j))
    return variants
