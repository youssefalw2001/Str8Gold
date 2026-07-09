"""Webhook notifications for scan verdicts.

Sends a formatted summary to Slack or Discord (auto-detected from the
webhook URL) when a target's verdict meets or exceeds a configured
severity threshold. Wire this to cron or CI and you get real-time
alerts when your bundle drifts, a drainer wallet lands in it, or a
new critical dep advisory hits.

Design goals:
  * Zero hard dependencies beyond aiohttp (already used by the scanner).
  * Payload never leaks evidence blobs — only titles, module, target.
  * Best-effort delivery — network failure is logged but does not fail
    the scan.
  * Verdict-tier threshold: only fire on states worth waking someone up.
"""
from __future__ import annotations

import asyncio
from typing import Iterable

import aiohttp

from .findings import FindingBucket, Severity
from .risk_score import RiskReport, score_bucket


# Verdict rank — used to gate whether we notify on a given severity.
_VERDICT_RANK = {
    "SAFE": 0,
    "LOW": 1,
    "SUSPECT": 2,
    "DANGEROUS": 3,
    "MALICIOUS": 4,
}

# Emoji hints (Slack / Discord both render standard unicode)
_VERDICT_EMOJI = {
    "SAFE": "\u2705",       # ✅
    "LOW": "\U0001F535",    # 🔵
    "SUSPECT": "\U0001F7E1", # 🟡
    "DANGEROUS": "\U0001F534",  # 🔴
    "MALICIOUS": "\U0001F6A8",  # 🚨
}


def _detect_provider(url: str) -> str:
    low = url.lower()
    if "hooks.slack.com" in low:
        return "slack"
    if "discord.com/api/webhooks" in low or "discordapp.com/api/webhooks" in low:
        return "discord"
    return "generic"


def _threshold_ok(verdict: str, threshold: str) -> bool:
    return _VERDICT_RANK.get(verdict, 0) >= _VERDICT_RANK.get(threshold.upper(), 3)


def _short_lines_for(bucket: FindingBucket, limit: int = 6) -> list[str]:
    lines: list[str] = []
    seen: set[tuple[str, str]] = set()
    for f in bucket.sorted():
        if f.severity < Severity.HIGH:
            continue
        key = (f.module, f.title)
        if key in seen:
            continue
        seen.add(key)
        lines.append(f"[{f.severity.name}] {f.module} :: {f.title}")
        if len(lines) >= limit:
            break
    return lines


def _slack_payload(target: str, risk: RiskReport, bucket: FindingBucket) -> dict:
    emoji = _VERDICT_EMOJI.get(risk.verdict, "")
    header = f"{emoji} *SentinelScan* :: `{target}` :: *{risk.verdict}* ({risk.score:.1f}/100)"
    summary = bucket.summary()
    summary_line = (
        f":red_circle: CRITICAL={summary['CRITICAL']}  "
        f":large_orange_diamond: HIGH={summary['HIGH']}  "
        f":large_yellow_circle: MEDIUM={summary['MEDIUM']}  "
        f":large_blue_circle: LOW={summary['LOW']}"
    )
    lines = _short_lines_for(bucket)
    finding_block = "\n".join(f"• `{line}`" for line in lines) or "_no high-severity findings_"
    drivers = "\n".join(f"• {r}" for r in risk.reasons) or "_no drivers_"
    return {
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": header}},
            {"type": "section", "text": {"type": "mrkdwn", "text": summary_line}},
            {"type": "section", "text": {
                "type": "mrkdwn",
                "text": f"*Top drivers*\n{drivers}",
            }},
            {"type": "section", "text": {
                "type": "mrkdwn",
                "text": f"*High-severity findings*\n{finding_block}",
            }},
        ],
        # Fallback text for notification centers
        "text": f"{risk.verdict} {target} score={risk.score:.1f}",
    }


def _discord_payload(target: str, risk: RiskReport, bucket: FindingBucket) -> dict:
    emoji = _VERDICT_EMOJI.get(risk.verdict, "")
    summary = bucket.summary()
    lines = _short_lines_for(bucket)
    finding_block = "\n".join(f"• `{line}`" for line in lines) or "_no high-severity findings_"
    drivers = "\n".join(f"• {r}" for r in risk.reasons) or "_no drivers_"
    color_map = {
        "SAFE": 0x137A3B, "LOW": 0x2C8AC9, "SUSPECT": 0xE0A800,
        "DANGEROUS": 0xC00000, "MALICIOUS": 0x7A0000,
    }
    return {
        "username": "SentinelScan",
        "embeds": [{
            "title": f"{emoji} {risk.verdict} :: {target}",
            "description": (
                f"**Risk score:** {risk.score:.1f} / 100\n"
                f"**Findings:** CRITICAL={summary['CRITICAL']} HIGH={summary['HIGH']} "
                f"MEDIUM={summary['MEDIUM']} LOW={summary['LOW']}"
            ),
            "color": color_map.get(risk.verdict, 0x666666),
            "fields": [
                {"name": "Top drivers", "value": drivers[:1024], "inline": False},
                {"name": "High-severity findings", "value": finding_block[:1024], "inline": False},
            ],
        }],
    }


def _generic_payload(target: str, risk: RiskReport, bucket: FindingBucket) -> dict:
    return {
        "tool": "sentinelscan",
        "target": target,
        "risk": risk.to_dict(),
        "summary": bucket.summary(),
        "high_findings": _short_lines_for(bucket, limit=10),
    }


def build_payload(
    provider: str, target: str, risk: RiskReport, bucket: FindingBucket,
) -> dict:
    if provider == "slack":
        return _slack_payload(target, risk, bucket)
    if provider == "discord":
        return _discord_payload(target, risk, bucket)
    return _generic_payload(target, risk, bucket)


async def _post_one(
    session: aiohttp.ClientSession, url: str, payload: dict,
) -> tuple[bool, str]:
    try:
        async with session.post(
            url, json=payload,
            timeout=aiohttp.ClientTimeout(total=10.0),
        ) as resp:
            body = await resp.text()
            ok = 200 <= resp.status < 300
            return ok, f"HTTP {resp.status} {body[:120]}"
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
        return False, str(exc)


async def notify(
    webhook_url: str,
    results: dict[str, FindingBucket],
    threshold: str = "DANGEROUS",
    verify_tls: bool = True,
) -> list[tuple[str, bool, str]]:
    """Fire one webhook per target that meets the threshold.

    Returns a list of (target, ok, message) tuples for CLI reporting.
    """
    provider = _detect_provider(webhook_url)
    connector = aiohttp.TCPConnector(ssl=verify_tls)
    async with aiohttp.ClientSession(
        connector=connector,
        headers={"User-Agent": "SentinelScan/2.1 Notifier"},
    ) as session:
        outputs: list[tuple[str, bool, str]] = []
        for target, bucket in results.items():
            risk = score_bucket(bucket)
            if not _threshold_ok(risk.verdict, threshold):
                outputs.append((target, True, f"skipped (verdict={risk.verdict})"))
                continue
            payload = build_payload(provider, target, risk, bucket)
            ok, msg = await _post_one(session, webhook_url, payload)
            outputs.append((target, ok, msg))
        return outputs


def valid_threshold(value: str) -> bool:
    return value.upper() in _VERDICT_RANK
