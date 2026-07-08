"""deadlock orchestrator: race + state-machine campaigns."""
from __future__ import annotations

import logging
from typing import Any

import aiohttp

from commonkit.report import Finding, Report, Severity
from deadlock.detectors import classify
from deadlock.racer import RaceRequest, burst
from deadlock.state_probes import (
    Step, execute, enumerate_variants,
)

log = logging.getLogger("deadlock.orchestrator")


async def race_endpoint(
    url: str,
    *,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    concurrency: int = 20,
    prefer_h2: bool = True,
    verify_tls: bool = False,
) -> Report:
    """Fire N concurrent identical requests via single-packet HTTP/2
    (falling back to concurrent HTTP/1.1) and classify the outcome."""
    from urllib.parse import urlparse
    p = urlparse(url)
    origin = f"{p.scheme}://{p.netloc}"
    path = p.path + (f"?{p.query}" if p.query else "")

    requests = [
        RaceRequest(method=method, path=path, headers=headers or {}, body=body or b"")
        for _ in range(concurrency)
    ]
    responses = await burst(origin, requests, prefer_h2=prefer_h2,
                              verify_tls=verify_tls)
    outcome = classify(responses)

    report = Report(tool="deadlock", target=url)
    report.stats = {
        "concurrency": concurrency,
        "verdict": outcome.verdict,
        "successes": outcome.successes,
        "failures": outcome.failures,
        "status_histogram": outcome.status_histogram,
        "unique_bodies": outcome.unique_bodies,
    }
    if outcome.verdict == "VULNERABLE_DUPLICATE":
        report.add(Finding(
            tool="deadlock", module="race",
            severity=Severity.CRITICAL,
            target=url,
            title=f"Race condition: {outcome.successes}/{concurrency} concurrent requests succeeded",
            evidence={
                "verdict": outcome.verdict,
                "status_histogram": outcome.status_histogram,
                "unique_bodies": outcome.unique_bodies,
                "sample_responses": outcome.evidence[:5],
            },
            reproduction=_race_repro(method, url, headers, body, concurrency),
            remediation=(
                "Enforce state changes with a database-level unique constraint or "
                "SELECT ... FOR UPDATE transaction. Redis SETNX or database advisory "
                "locks work if the state isn't in an SQL row."
            ),
        ))
    elif outcome.verdict == "SILENT_MULTIPLE":
        report.add(Finding(
            tool="deadlock", module="race",
            severity=Severity.HIGH,
            target=url,
            title=f"Silent multi-apply: all {concurrency} concurrent requests returned identical 2xx",
            evidence={
                "detail": outcome.detail,
                "status_histogram": outcome.status_histogram,
                "sample_responses": outcome.evidence[:5],
            },
            reproduction=_race_repro(method, url, headers, body, concurrency),
            remediation="Verify idempotency: does N-fold execution mutate state N times or once?",
        ))
    return report


async def probe_flow(
    session: aiohttp.ClientSession, flow: list[Step],
) -> Report:
    """Run direct + every state-machine variant. Report divergences."""
    report = Report(tool="deadlock", target=flow[0].url if flow else "")
    if not flow:
        return report

    baseline = await execute(session, flow)
    report.stats["baseline_divergence"] = baseline.divergence

    variants = enumerate_variants(flow)
    log.info("running %d flow variants", len(variants))
    for label, variant_flow in variants:
        result = await execute(session, variant_flow)
        # Every step in the variant that returned 2xx AND was "out of order"
        # in the flow's original sequence is a divergence signal.
        succeeded_out_of_band = _find_out_of_band_success(result, baseline)
        if succeeded_out_of_band:
            report.add(Finding(
                tool="deadlock", module="state_machine",
                severity=Severity.HIGH,
                target=flow[0].url,
                title=f"State machine accepts variant '{label}'",
                evidence={
                    "variant": label,
                    "steps": result.steps_run,
                    "out_of_band_successes": succeeded_out_of_band,
                    "divergence": result.divergence,
                },
                remediation=(
                    "Enforce state transitions server-side with a state column + "
                    "guarded transition table. Reject any request whose expected "
                    "prior state doesn't match the record."
                ),
            ))
    report.stats["variants_tested"] = len(variants)
    return report


def _find_out_of_band_success(
    result, baseline,
) -> list[dict]:
    """A step that returned 2xx in the variant sequence when its baseline
    counterpart would have required a prior step is flagged."""
    hits: list[dict] = []
    baseline_by_name = {r["step"]: r for r in baseline.responses}
    for i, r in enumerate(result.responses):
        # Was this step's prerequisite skipped in the variant?
        if 200 <= r.get("status", 0) < 300:
            step_names_run_before = set(x["step"] for x in result.responses[:i])
            step_names_run_before_baseline = set(
                x["step"] for x in baseline.responses[:baseline_index(baseline, r["step"])]
            ) if r["step"] in baseline_by_name else set()
            missing = step_names_run_before_baseline - step_names_run_before
            if missing:
                hits.append({
                    "step": r["step"],
                    "status": r["status"],
                    "missing_prereqs": sorted(missing),
                })
    return hits


def baseline_index(baseline, step_name: str) -> int:
    for i, r in enumerate(baseline.responses):
        if r["step"] == step_name:
            return i
    return 0


def _race_repro(
    method: str, url: str, headers: dict | None, body: bytes | None, n: int,
) -> str:
    lines = [
        f"# Race the same request {n} times against {url}",
        f"# python -m deadlock race --url {url} --method {method} \\",
        f"#   --concurrency {n}",
    ]
    if headers:
        for k, v in list(headers.items())[:3]:
            lines.append(f"#   --header '{k}: {v}' \\")
    if body:
        lines.append(f"#   --data '{body.decode('utf-8', errors='replace')[:120]}'")
    return "\n".join(lines)
