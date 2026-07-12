"""Offline orchestration for the GMGN behavioral twin.

This module combines redacted observed contracts, frontend-derived endpoints,
production calibration, surface diffing, risk ranking, high-value authorization
assessment, and simulator matrices into one deterministic research report. It
never sends network traffic and never upgrades inferred or synthetic behavior to
production evidence.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from typing import Any, Mapping

from .behavioral_simulator import run_security_matrix
from .contract_registry import ContractRegistry
from .high_value_assessment import rank_high_value
from .lifecycle_simulator import run_lifecycle_matrix
from .production_calibration import observed_2026_07_profile
from .reflection_audit import audit_records as reflection_audit_records
from .reflection_audit import summary as reflection_summary
from .surface_diff import (
    SurfaceRecord,
    diff_surfaces,
    merge_records,
    rank_surface,
    records_from_frontend,
    records_from_registry,
)


@dataclass(frozen=True)
class ResearchInputs:
    observed_records: tuple[Mapping[str, Any], ...] = ()
    frontend_endpoints: tuple[Mapping[str, Any] | str, ...] = ()
    previous_surface: tuple[SurfaceRecord, ...] = ()
    har_records: tuple[Mapping[str, Any], ...] = ()


@dataclass
class ResearchReport:
    observed_contracts: int
    frontend_candidates: int
    merged_surface_count: int
    production_profile: dict[str, Any]
    surface_diff: dict[str, Any]
    ranked_candidates: list[dict[str, Any]]
    high_value_candidates: list[dict[str, Any]]
    behavioral_matrix: list[dict[str, Any]]
    lifecycle_matrix: list[dict[str, Any]]
    reflection_audit: dict[str, Any] = field(default_factory=dict)
    readiness: dict[str, Any] = field(default_factory=dict)
    digest_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 3,
            "observed_contracts": self.observed_contracts,
            "frontend_candidates": self.frontend_candidates,
            "merged_surface_count": self.merged_surface_count,
            "production_profile": self.production_profile,
            "surface_diff": self.surface_diff,
            "ranked_candidates": self.ranked_candidates,
            "high_value_candidates": self.high_value_candidates,
            "behavioral_matrix": self.behavioral_matrix,
            "lifecycle_matrix": self.lifecycle_matrix,
            "reflection_audit": self.reflection_audit,
            "readiness": self.readiness,
            "digest_sha256": self.digest_sha256,
        }


def _readiness(
    observed_count: int,
    frontend_count: int,
    ranked: list[dict[str, Any]],
    high_value: list[dict[str, Any]],
) -> dict[str, Any]:
    observed_high = sum(
        1 for item in ranked
        if item["confidence"] == "observed_production" and item["score"] >= 60
    )
    inferred_high = sum(
        1 for item in ranked
        if item["confidence"] == "inferred_frontend" and item["score"] >= 60
    )
    observed_critical_impact = sum(
        1 for item in high_value
        if item["confidence"] == "observed_production" and item["score"] >= 80
    )

    blockers: list[str] = []
    if observed_count == 0:
        blockers.append("No redacted production contracts were supplied.")
    if frontend_count == 0:
        blockers.append("No frontend-derived endpoint inventory was supplied.")
    if observed_high == 0:
        blockers.append("No high-risk endpoint is backed by observed production traffic.")
    if observed_critical_impact == 0:
        blockers.append("No critical-impact candidate is backed by a production-observed endpoint contract.")

    stage = (
        "controlled_live_confirmation_ready"
        if observed_count > 0 and observed_high > 0
        else "offline_prioritization_ready"
        if observed_count > 0 or frontend_count > 0
        else "model_only"
    )
    return {
        "stage": stage,
        "observed_high_risk_candidates": observed_high,
        "frontend_high_risk_candidates": inferred_high,
        "observed_critical_impact_candidates": observed_critical_impact,
        "blockers": blockers,
        "production_equivalence_claimed": False,
        "critical_vulnerability_claimed": False,
        "note": (
            "Endpoint ranking is hypothesis generation only. A critical finding requires a controlled, "
            "program-authorized revocation, cross-account authority, or persistent state-effect proof."
        ),
    }


def build_report(inputs: ResearchInputs, top_n: int = 20) -> ResearchReport:
    registry = ContractRegistry()
    registry.ingest(inputs.observed_records)
    registry_dict = registry.to_dict()

    observed = records_from_registry(registry_dict)
    frontend = records_from_frontend(inputs.frontend_endpoints)
    merged = merge_records([*observed, *frontend])
    diff = diff_surfaces(inputs.previous_surface, merged)
    ranked = [item.to_dict() for item in rank_surface(merged)[:top_n]]
    high_value = [item.to_dict() for item in rank_high_value(merged)[:top_n]]

    reflection = reflection_summary(reflection_audit_records(inputs.har_records)) if inputs.har_records else {
        "total_candidates": 0,
        "by_tier": {"critical-review": 0, "high": 0, "medium": 0, "low": 0},
        "by_context": {},
        "encoded_reflections": 0,
        "top": [],
        "note": "No HAR records supplied; reflection audit skipped.",
    }

    report = ResearchReport(
        observed_contracts=registry_dict["contract_count"],
        frontend_candidates=len(frontend),
        merged_surface_count=len(merged),
        production_profile=observed_2026_07_profile().to_dict(),
        surface_diff=diff.to_dict(),
        ranked_candidates=ranked,
        high_value_candidates=high_value,
        behavioral_matrix=run_security_matrix(),
        lifecycle_matrix=run_lifecycle_matrix(),
        reflection_audit=reflection,
        readiness=_readiness(
            registry_dict["contract_count"],
            len(frontend),
            ranked,
            high_value,
        ),
    )
    payload = repr({k: v for k, v in report.to_dict().items() if k != "digest_sha256"})
    report.digest_sha256 = sha256(payload.encode()).hexdigest()
    return report
