"""Scan orchestration — dispatches modules per target."""
from __future__ import annotations

import asyncio
from urllib.parse import urlparse

from .findings import FindingBucket
from .http_client import build_session
from .modules import (
    dependency_module,
    dns_module,
    dom_module,
    exposure_module,
    injection_module,
    intel_module,
    js_module,
    jwt_module,
    obfuscation_module,
    secrets_module,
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
    await asyncio.gather(
        dom_module.run(target, session, bucket, assets),
        secrets_module.run(target, bucket, assets),
        web3_module.run(target, bucket, assets),
        wallet_intent_module.run(target, bucket, assets),
        intel_module.run(target, bucket, assets),
        obfuscation_module.run(target, bucket, assets),
        jwt_module.run(target, bucket, assets),
        dependency_module.run(target, bucket, assets),
        return_exceptions=False,
    )

    # Phase 4: optional active probes.
    if run_injection:
        await injection_module.run(target, session, bucket, assets)


async def scan_targets(
    targets: list[str],
    concurrency: int = 20,
    timeout: float = 15.0,
    run_injection: bool = True,
    verify_tls: bool = False,
) -> dict[str, FindingBucket]:
    normalized = [_normalize_target(t) for t in targets if t.strip()]
    results: dict[str, FindingBucket] = {t: FindingBucket() for t in normalized}

    async with build_session(
        concurrency=concurrency, timeout=timeout, verify_tls=verify_tls
    ) as session:
        await asyncio.gather(*(
            _scan_single(t, session, results[t], run_injection)
            for t in normalized
        ))
    return results
