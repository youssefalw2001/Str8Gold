"""hydra orchestrator — runs discovery + all six probe modules."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import aiohttp

from commonkit.report import Finding, Report, Severity
from hydra.cache_poison import probe_url as cache_poison_probe
from hydra.deception import probe_url as deception_probe
from hydra.discovery import Discovery, Endpoint, discover
from hydra.downgrade import probe_url as downgrade_probe
from hydra.param_cloak import probe_url as param_cloak_probe
from hydra.smuggle import probe_url as smuggle_probe

log = logging.getLogger("hydra.orchestrator")


@dataclass
class RunConfig:
    skip_cache_poison: bool = False
    skip_param_cloak: bool = False
    skip_smuggle: bool = False
    skip_deception: bool = False
    skip_downgrade: bool = False
    max_endpoints: int = 25


async def run(
    session: aiohttp.ClientSession, base_url: str,
    *, config: RunConfig | None = None,
) -> Report:
    cfg = config or RunConfig()
    report = Report(tool="hydra", target=base_url)

    log.info("phase 1/6: discovery")
    disc = await discover(session, base_url, max_endpoints=cfg.max_endpoints)
    report.stats["discovery"] = {
        "cdns_detected": disc.cdns_detected,
        "endpoints_probed": len(disc.endpoints),
        "notes": disc.caching_layer_notes,
    }
    _emit_discovery_info(disc, report)

    targets = _select_probe_targets(disc, base_url)
    log.info("hydra will attack %d endpoint(s)", len(targets))

    if not cfg.skip_cache_poison:
        log.info("phase 2/6: cache-poisoning probes on %d target(s)", len(targets))
        for t in targets:
            findings = await cache_poison_probe(session, t)
            for f in findings:
                report.add(f)

    if not cfg.skip_param_cloak:
        log.info("phase 3/6: parameter cloaking probes")
        for t in targets:
            findings = await param_cloak_probe(session, t)
            for f in findings:
                report.add(f)

    if not cfg.skip_deception:
        log.info("phase 4/6: cache-deception probes")
        # Deception probes derive their own path candidates from the origin,
        # so we only run it once against the origin, not per-endpoint.
        findings = await deception_probe(session, base_url)
        for f in findings:
            report.add(f)

    if not cfg.skip_smuggle:
        log.info("phase 5/6: request smuggling probes (raw socket)")
        # Run smuggle only against the base URL — sending raw H1 to every
        # discovered endpoint is redundant and noisy.
        try:
            findings = await smuggle_probe(base_url)
            for f in findings:
                report.add(f)
        except Exception as e:
            log.warning("smuggle probe failed: %s", e)

    if not cfg.skip_downgrade:
        log.info("phase 6/6: HTTP/2 downgrade probes")
        try:
            findings = await downgrade_probe(base_url)
            for f in findings:
                report.add(f)
        except Exception as e:
            log.warning("downgrade probe failed: %s", e)

    report.stats["counts"] = report.by_severity()
    return report


def _select_probe_targets(disc: Discovery, base_url: str) -> list[str]:
    """From discovery, choose the endpoints worth probing.

    Prefer cacheable ones. Always include the base URL. Never exceed a
    reasonable ceiling so a big crawl doesn't blow probe budget.
    """
    targets: list[str] = []
    for ep in disc.endpoints:
        if ep.is_cached or ep.is_probably_cacheable:
            targets.append(ep.url)
    if base_url not in targets:
        targets.insert(0, base_url)
    # Dedupe while preserving order
    seen: set[str] = set()
    ordered: list[str] = []
    for t in targets:
        if t in seen:
            continue
        seen.add(t)
        ordered.append(t)
    return ordered[:8]


def _emit_discovery_info(disc: Discovery, report: Report) -> None:
    if disc.cdns_detected:
        report.add(Finding(
            tool="hydra", module="discovery",
            severity=Severity.INFO, target=disc.base_url,
            title=f"CDN/cache layer(s) detected: {', '.join(disc.cdns_detected)}",
            evidence={"cdns": disc.cdns_detected,
                      "baseline_headers": disc.baseline_headers},
        ))
