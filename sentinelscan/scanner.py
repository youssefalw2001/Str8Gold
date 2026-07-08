"""Scan orchestration — dispatches modules per target."""
from __future__ import annotations

import asyncio
from urllib.parse import urlparse

from .findings import FindingBucket
from .http_client import build_session
from .integrity import (
    BaselineStore,
    ManifestStore,
    apply_findings as integrity_apply_findings,
    apply_manifest_findings,
    compare_manifest,
    compare_target as integrity_compare_target,
    update_baseline as integrity_update_baseline,
)
from .modules import (
    dependency_module,
    dispatch_module,
    dns_module,
    dom_module,
    encoded_secrets_module,
    exposure_module,
    identifier_module,
    injection_module,
    intel_module,
    js_module,
    jwt_module,
    obfuscation_module,
    runtime_module,
    secrets_module,
    sourcemap_module,
    transport_module,
    wallet_intent_module,
    web3_module,
)


def _normalize_target(target: str) -> str:
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    return target.rstrip("/")


async def _scan_single(
    target: str,
    session,
    bucket: FindingBucket,
    run_injection: bool,
    run_runtime: bool,
    baseline_store: BaselineStore | None,
    baseline_update: bool,
    manifest_store: ManifestStore | None,
) -> None:
    parsed = urlparse(target)
    if not parsed.netloc:
        return

    # Phase 1: cheap, parallel — DNS, TLS/headers/CORS, path exposure.
    await asyncio.gather(
        dns_module.run(target, bucket),
        transport_module.run(target, session, bucket),
        exposure_module.run(target, session, bucket),
        return_exceptions=False,
    )

    # Phase 2: harvest HTML + all reachable JS/JSON assets; feeds downstream.
    assets = await js_module.harvest(target, session, bucket)

    # Phase 3: content analysis — parallel, all read-only against `assets`.
    phase3_tasks = [
        dom_module.run(target, session, bucket, assets),
        secrets_module.run(target, bucket, assets),
        web3_module.run(target, bucket, assets),
        wallet_intent_module.run(target, bucket, assets),
        intel_module.run(target, bucket, assets),
        obfuscation_module.run(target, bucket, assets),
        jwt_module.run(target, bucket, assets),
        dependency_module.run(target, bucket, assets),
        sourcemap_module.run(target, bucket, assets),
        dispatch_module.run(target, bucket, assets),
        encoded_secrets_module.run(target, bucket, assets),
        identifier_module.run(target, bucket, assets),
    ]
    if run_runtime:
        phase3_tasks.append(runtime_module.run(target, bucket, assets))
    await asyncio.gather(*phase3_tasks, return_exceptions=False)

    # Phase 4: optional active probes.
    if run_injection:
        await injection_module.run(target, session, bucket, assets)

    # Phase 5: integrity diff against a persisted baseline (optional).
    if baseline_store is not None:
        is_first_run = not baseline_store.has_target(target)
        drift = integrity_compare_target(target, assets, baseline_store)
        integrity_apply_findings(target, drift, bucket, is_first_run)
        if baseline_update or is_first_run:
            integrity_update_baseline(target, assets, baseline_store)

    # Phase 6: manifest comparison (optional, independent of baseline).
    if manifest_store is not None:
        manifest_drift = compare_manifest(target, assets, manifest_store)
        apply_manifest_findings(target, manifest_drift, bucket, manifest_store)


async def scan_targets(
    targets: list[str],
    concurrency: int = 20,
    timeout: float = 15.0,
    run_injection: bool = True,
    verify_tls: bool = False,
    run_runtime: bool = False,
    baseline_store: BaselineStore | None = None,
    baseline_update: bool = False,
    manifest_store: ManifestStore | None = None,
    enrich: bool = False,
) -> dict[str, FindingBucket]:
    normalized = [_normalize_target(t) for t in targets if t.strip()]
    results: dict[str, FindingBucket] = {t: FindingBucket() for t in normalized}

    async with build_session(
        concurrency=concurrency, timeout=timeout, verify_tls=verify_tls
    ) as session:
        await asyncio.gather(*(
            _scan_single(
                t, session, results[t],
                run_injection=run_injection,
                run_runtime=run_runtime,
                baseline_store=baseline_store,
                baseline_update=baseline_update,
                manifest_store=manifest_store,
            )
            for t in normalized
        ))

    # Persist baseline once at the end so we do a single write per scan.
    if baseline_store is not None:
        baseline_store.save()

    # On-chain enrichment pass — validate and enrich key findings with dollar values
    if enrich:
        from .enrichment import _enrich_findings
        for target, bucket in results.items():
            _enrich_findings(bucket)

    return results
