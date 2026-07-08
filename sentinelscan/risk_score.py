"""Unified risk scoring.

Combines all findings for a given target into a single 0-100 score plus a
tiered verdict. The scoring is deliberately conservative for INFO/LOW
findings (they should not push a clean site above SUSPECT) and heavily
weights indicators that have real compromise semantics:

  * ``intel.drainer`` — a match is essentially a verdict on its own
  * ``intel.host`` / ``intel.script`` — same class
  * ``wallet.intent`` CRITICAL — unlimited approval / permit trap detected
  * ``obfuscation.fingerprint`` — hostile-tooling on a wallet site
  * ``secrets`` CRITICAL — exposed key material

v2.2.1: Risk scoring now distinguishes between:
  - EXPLOITABLE: findings where the full attack chain is confirmed
  - BEST-PRACTICE: findings that are technically correct violations but
    require additional prerequisites or are not directly exploitable

The score derivation is transparent (each finding contributes ``base *
severity_weight * module_multiplier``) so operators can audit why a site
scored the way it did.
"""
from __future__ import annotations

from dataclasses import dataclass

from .findings import FindingBucket, Severity


# Base contribution per severity, before module weighting.
_SEVERITY_BASE: dict[Severity, float] = {
    Severity.INFO: 0.4,
    Severity.LOW: 1.5,
    Severity.MEDIUM: 4.0,
    Severity.HIGH: 9.0,
    Severity.CRITICAL: 22.0,
}

# Module multipliers — how much a finding of a given class weighs.
# v2.2.1: Weights recalibrated after field test. Modules that produced
# mostly false positives or best-practice violations (not exploitable)
# are weighted DOWN. Modules with confirmed exploit chains weighted UP.
#
# WEIGHT PHILOSOPHY:
#   3.0 = smoking gun, confirmed compromise indicator
#   2.0 = high-confidence weaponization primitive (verified exploitable)
#   1.0-1.5 = real vulnerability, requires prerequisites to exploit
#   0.5-0.9 = best-practice violation, real but not directly exploitable
#   0.1-0.4 = informational, hygiene finding
_MODULE_WEIGHTS: dict[str, float] = {
    # Highest-confidence compromise indicators (verified in field test)
    "intel.drainer": 3.0,
    "intel.host": 2.5,
    "intel.script": 2.5,
    "web3.address": 2.5,
    "web3.host": 2.0,
    # High-confidence weaponization primitives
    "wallet.intent": 2.0,
    "obfuscation.fingerprint": 1.8,
    "secrets": 1.7,
    # v2.2 modules — recalibrated after field test FP analysis
    "wallet.dispatch": 1.2,        # was 1.9 — many are SDK artifacts
    "secrets.encoded": 1.0,        # was 1.6 — IDL constants inflate this
    "obfuscation.identifiers": 1.0, # was 1.4 — needs more tuning
    "integrity.manifest": 2.0,     # CI manifest mismatch = real
    # Real-but-common web3 hygiene
    "obfuscation.entropy": 1.2,
    "dom.postmessage": 1.0,        # was 1.4 — many are polyfill MessageChannel
    "web3.signature": 1.1,
    "deps.vulnerable": 1.3,
    "jwt": 1.1,
    # Hygiene / posture — real violations but NOT directly exploitable
    "transport.tls": 0.8,          # was 1.0 — real but needs MITM prereq
    "transport.headers": 0.6,      # was 0.8 — best-practice, not exploit
    "transport.cors": 1.1,
    "dns.email": 0.4,              # was 0.6 — SPF/DMARC is hygiene
    "dns.tls": 0.3,                # was 0.5 — CAA is hygiene
    "dns.takeover": 1.6,
    "dom.sri": 0.5,                # was 0.9 — field test showed most are noise
    "dom.iframe": 0.5,             # was 0.7
    "dom.inline": 0.3,             # was 0.5
    "dom.tabnabbing": 0.2,         # was 0.4
    "assets.sourcemap": 0.5,       # was 0.7 — recon value only
    "exposure": 1.4,
    "injection.xss": 1.5,
    "injection.redirect": 1.0,
    "deps.inventory": 0.3,         # was 0.5
    "intel.third_party": 0.2,      # was 0.3
    "intel.fresh_address": 1.8,
    "web3.rpc": 0.3,               # was 0.4
    "runtime.dom": 1.2,
    # Sourcemap module — recon value, not exploitable directly
    "sourcemap.secret": 1.2,       # was 1.5 — tightened regex reduces FPs
    "sourcemap.structure": 0.4,    # was 0.6 — recon only
    "sourcemap.sensitive_path": 0.5, # was 0.8 — recon only
    "sourcemap": 0.2,              # was 0.3
}

_DEFAULT_WEIGHT = 1.0


@dataclass(slots=True)
class RiskReport:
    score: float                   # 0.0 - 100.0
    verdict: str                   # SAFE / LOW / SUSPECT / DANGEROUS / MALICIOUS
    reasons: list[str]             # Top drivers of the score
    critical_count: int
    high_count: int

    def to_dict(self) -> dict:
        return {
            "score": round(self.score, 1),
            "verdict": self.verdict,
            "reasons": self.reasons,
            "critical": self.critical_count,
            "high": self.high_count,
        }


def _verdict_for(score: float, critical: int) -> str:
    # Any drainer / phishing infra hit forces MALICIOUS regardless of raw score
    if critical >= 3 or score >= 85:
        return "MALICIOUS"
    if score >= 60:
        return "DANGEROUS"
    if score >= 30:
        return "SUSPECT"
    if score >= 10:
        return "LOW"
    return "SAFE"


def score_bucket(bucket: FindingBucket) -> RiskReport:
    total = 0.0
    contributions: list[tuple[float, str, str]] = []  # (contrib, module, title)
    critical_count = 0
    high_count = 0

    for f in bucket.items:
        weight = _MODULE_WEIGHTS.get(f.module, _DEFAULT_WEIGHT)
        contrib = _SEVERITY_BASE[f.severity] * weight
        total += contrib
        contributions.append((contrib, f.module, f.title))
        if f.severity == Severity.CRITICAL:
            critical_count += 1
        elif f.severity == Severity.HIGH:
            high_count += 1

    # Compress into 0..100 with a soft ceiling so a big pile of MEDIUMs
    # can climb high, but a single CRITICAL drainer hit alone can lock in
    # the MALICIOUS tier.
    score = 100.0 * (1.0 - 1.0 / (1.0 + total / 50.0))

    # Force MALICIOUS tier on any direct compromise indicator
    force_max = any(
        f.severity == Severity.CRITICAL
        and f.module in ("intel.drainer", "intel.host", "intel.script",
                         "web3.address", "web3.host")
        for f in bucket.items
    )
    if force_max:
        score = max(score, 90.0)

    verdict = _verdict_for(score, critical_count)

    contributions.sort(reverse=True)
    reasons = [
        f"[{module}] {title} (+{contrib:.1f})"
        for contrib, module, title in contributions[:5]
    ]

    return RiskReport(
        score=score,
        verdict=verdict,
        reasons=reasons,
        critical_count=critical_count,
        high_count=high_count,
    )
