"""voucher orchestrator."""
from __future__ import annotations

import asyncio
import logging
import string
from typing import Any

import aiohttp

from commonkit.report import Finding, Report, Severity
from voucher.predictability import analyze
from voucher.probes import (
    ProbeResult, balance_check_enum, pin_bruteforce, redeem_race,
    digits_generator, alnum_generator, sequential_generator,
)
from voucher.space_detector import Space, detect_space, is_bruteforceable

log = logging.getLogger("voucher.orchestrator")


async def full_audit(
    session: aiohttp.ClientSession,
    *,
    sample_codes: list[str],
    balance_endpoint: str | None = None,
    redeem_endpoint: str | None = None,
    pin_endpoint: str | None = None,
    pin_length: int = 4,
    enum_tries: int = 200,
    race_concurrency: int = 20,
    known_valid_code: str | None = None,
    auth_headers: dict[str, str] | None = None,
) -> Report:
    report = Report(tool="voucher",
                     target=balance_endpoint or redeem_endpoint or "voucher")

    # 1. Space detection
    space = detect_space(sample_codes)
    feasible, hours = is_bruteforceable(space)
    report.stats["space"] = {
        "charset": space.charset_name, "template": space.template,
        "total_combinations": space.total_combinations,
        "brute_hours": round(hours, 2),
        "brute_feasible": feasible,
    }
    if feasible:
        report.add(Finding(
            tool="voucher", module="space",
            severity=Severity.HIGH, target=str(space.template),
            title=f"Code space brute-forceable in {hours:.1f} hours (feasible)",
            evidence=report.stats["space"],
            remediation="Increase code entropy to >= 128 bits. Enforce rate limiting on balance/redeem endpoints.",
        ))

    # 2. Predictability
    pred = analyze(sample_codes)
    report.stats["predictability"] = {
        "sequential": pred.sequential,
        "arithmetic_step": pred.arithmetic_step,
        "timestamp_leading": pred.timestamp_leading,
        "fixed_prefix": pred.fixed_prefix,
        "fixed_suffix": pred.fixed_suffix,
        "shannon": round(pred.shannon_entropy_bits_per_char, 2),
        "score": round(pred.predictability_score, 2),
    }
    if pred.predictability_score >= 0.5:
        report.add(Finding(
            tool="voucher", module="predictability",
            severity=Severity.CRITICAL if pred.sequential else Severity.HIGH,
            target="code_generation",
            title=f"Codes are predictable (score {pred.predictability_score:.2f})",
            evidence=report.stats["predictability"],
            remediation="Generate codes from a cryptographic RNG. Reject sequential or timestamp-derived schemes entirely.",
        ))

    # 3. Balance-check enumeration
    if balance_endpoint:
        # Pick a generator matching the detected space
        if space.charset_name == "digits":
            gen = digits_generator(length=space.length_min)
        elif "upper" in space.charset_name and "alnum" in space.charset_name:
            gen = alnum_generator(length=space.length_min, upper=True)
        else:
            gen = alnum_generator(length=space.length_min, upper=True)
        result = await balance_check_enum(
            session, balance_endpoint.replace("CODE", "{code}"),
            gen, tries=enum_tries,
        )
        report.stats["balance_enum"] = result.__dict__
        if result.positives > 0:
            report.add(Finding(
                tool="voucher", module="enumeration",
                severity=Severity.CRITICAL, target=balance_endpoint,
                title=f"Random enumeration yielded {result.positives}/{result.tried} valid codes",
                evidence={"positives": result.positives, "tried": result.tried,
                          "sample": result.sample_positives,
                          "lockout": result.lockout_hit},
                remediation="Rate-limit balance/redeem endpoints per IP and per session. Return identical responses for valid-but-empty vs invalid codes.",
            ))
        elif not result.lockout_hit:
            report.add(Finding(
                tool="voucher", module="enumeration",
                severity=Severity.MEDIUM, target=balance_endpoint,
                title=f"No lockout observed after {result.tried} enumeration attempts",
                evidence={"tried": result.tried},
                remediation="Add rate limiting at the balance/redeem surface — either progressive delay or hard lockout.",
            ))

    # 4. PIN brute-force
    if pin_endpoint and known_valid_code:
        result = await pin_bruteforce(
            session,
            pin_endpoint.replace("CODE", known_valid_code).replace("PIN", "{pin}"),
            pin_length=pin_length, pin_charset=string.digits,
            max_tries=10 ** pin_length,
        )
        report.stats["pin_brute"] = result.__dict__
        if result.positives:
            report.add(Finding(
                tool="voucher", module="pin_brute",
                severity=Severity.CRITICAL, target=pin_endpoint,
                title=f"PIN discovered via brute force: {result.positives[0]}",
                evidence={"pin_found": result.positives[0],
                          "tried": result.tried},
                remediation="Lock out after 3-5 wrong PIN attempts per card per hour.",
            ))
        elif not result.lockout_hit and result.tried >= 100:
            report.add(Finding(
                tool="voucher", module="pin_brute",
                severity=Severity.HIGH, target=pin_endpoint,
                title=f"No PIN lockout after {result.tried} attempts",
                evidence={"tried": result.tried},
                remediation="Add PIN attempt rate limit with lockout.",
            ))

    # 5. Redemption race
    if redeem_endpoint and known_valid_code:
        outcome = await redeem_race(
            redeem_endpoint, known_valid_code,
            headers=auth_headers or {},
            concurrency=race_concurrency,
        )
        report.stats["redeem_race"] = {
            "verdict": outcome.verdict, "successes": outcome.successes,
            "failures": outcome.failures,
            "status_histogram": outcome.status_histogram,
        }
        if outcome.verdict == "VULNERABLE_DUPLICATE":
            report.add(Finding(
                tool="voucher", module="race",
                severity=Severity.CRITICAL, target=redeem_endpoint,
                title=f"Redemption race: {outcome.successes}/{race_concurrency} concurrent redeem attempts succeeded",
                evidence={"verdict": outcome.verdict,
                          "successes": outcome.successes,
                          "concurrency": race_concurrency,
                          "sample": outcome.evidence[:5]},
                remediation="Enforce redemption with an atomic DB constraint (unique redemption row, SELECT FOR UPDATE, or advisory lock).",
            ))

    return report
