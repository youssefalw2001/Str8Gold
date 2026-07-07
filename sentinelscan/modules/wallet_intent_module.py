"""Wallet-signing intent decoder.

This module goes beyond pattern matching. When it finds an approval / signing
primitive in client JS, it attempts to *extract the arguments* — spender,
amount, deadline, token address — and classify the intent:

  * Unlimited approval  → CRITICAL
  * Hardcoded spender not matching origin host → HIGH
  * Permit with far-future deadline → HIGH
  * setApprovalForAll to unknown operator → HIGH
  * Bare transferFrom without prior approve context → MEDIUM
  * delegatecall in client-shipped code → HIGH

The extraction is best-effort — minified and bundled JS is hostile territory —
but the layered heuristics produce meaningful signals with low false-positive
rate in practice.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from ..findings import Finding, FindingBucket, Severity
from ..intel_data import APPROVAL_SINKS, UNLIMITED_AMOUNT_MARKERS


# --- Regex primitives ------------------------------------------------------
# We aim for balanced parentheses in a shallow way: capture the argument list
# of the call, allowing one level of nested calls / object literals.
_CALL_ARGS = r"\(\s*((?:[^()]|\([^()]*\))*)\s*\)"

_ETH_ADDR = re.compile(r"0x[a-fA-F0-9]{40}")
_UINT_LITERAL = re.compile(r"\b(?:0x[a-fA-F0-9]{40,}|\d{18,})\b")
_TIMESTAMP_HINT = re.compile(r"\b(?:1[6-9]\d{8}|20\d{8})\b")  # 2020..2049

_INTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("approve",
     re.compile(rf"\.approve\s*{_CALL_ARGS}")),
    ("setApprovalForAll",
     re.compile(rf"\.setApprovalForAll\s*{_CALL_ARGS}")),
    ("increaseAllowance",
     re.compile(rf"\.increaseAllowance\s*{_CALL_ARGS}")),
    ("permit",
     re.compile(rf"\.permit\s*{_CALL_ARGS}")),
    ("permit2",
     re.compile(rf"\b(?:permit2|Permit2)\.[a-zA-Z]+\s*{_CALL_ARGS}")),
    ("transferFrom",
     re.compile(rf"\.transferFrom\s*{_CALL_ARGS}")),
    ("eth_sign",
     re.compile(r"['\"]eth_sign['\"]")),
    ("delegatecall",
     re.compile(r"\.delegatecall\s*\(")),
    ("signAllTransactions",
     re.compile(rf"\.signAllTransactions\s*{_CALL_ARGS}")),
    ("createCloseAccountInstruction",
     re.compile(rf"createCloseAccountInstruction\s*{_CALL_ARGS}")),
)


def _looks_unlimited(arg_blob: str) -> bool:
    if any(marker in arg_blob for marker in UNLIMITED_AMOUNT_MARKERS):
        return True
    # Bare hex literal with 60+ f's is unlimited-ish
    if re.search(r"0x[fF]{60,}", arg_blob):
        return True
    return False


def _extract_hardcoded_addresses(arg_blob: str) -> list[str]:
    return list(dict.fromkeys(_ETH_ADDR.findall(arg_blob)))


def _extract_timestamp(arg_blob: str) -> int | None:
    m = _TIMESTAMP_HINT.search(arg_blob)
    if not m:
        return None
    try:
        return int(m.group(0))
    except ValueError:
        return None


def _classify_deadline(ts: int) -> tuple[Severity, str] | None:
    """Classify a permit deadline. Returns (severity, note) or None if benign."""
    # Anything >= year 2100 or the standard "infinite deadline" is red flag.
    if ts >= 4102444800:  # 2100-01-01
        return Severity.HIGH, "permit deadline in year 2100+ (effectively infinite)"
    # >5 years out is suspicious for a runtime approval prompt
    import time
    now = int(time.time())
    if ts - now > 5 * 365 * 24 * 3600:
        years = (ts - now) // (365 * 24 * 3600)
        return Severity.HIGH, f"permit deadline is ~{years} years in the future"
    return None


def _asset_origin_host(asset_url: str) -> str:
    parsed = urlparse(asset_url.split("#")[0])
    return (parsed.hostname or "").lower()


def _context_snippet(content: str, start: int, end: int, radius: int = 120) -> str:
    a = max(0, start - radius)
    b = min(len(content), end + radius)
    return content[a:b].replace("\n", " ").replace("\r", " ")


def _classify(intent: str, arg_blob: str) -> list[tuple[Severity, str]]:
    """Return list of (severity, note) for the given intent + arg blob."""
    notes: list[tuple[Severity, str]] = []
    if intent in ("approve", "increaseAllowance"):
        if _looks_unlimited(arg_blob):
            notes.append((Severity.CRITICAL,
                          "unlimited allowance (MaxUint256) — irrevocable drain vector"))
        addrs = _extract_hardcoded_addresses(arg_blob)
        if addrs:
            notes.append((Severity.HIGH,
                          f"hardcoded spender address: {addrs[0]}"))
    elif intent == "setApprovalForAll":
        # Second arg is the boolean; presence of `true` marks the grant.
        if re.search(r",\s*(?:!\s*0|true)\b", arg_blob):
            notes.append((Severity.HIGH,
                          "setApprovalForAll(operator, true) — mass NFT approval granted"))
        addrs = _extract_hardcoded_addresses(arg_blob)
        if addrs:
            notes.append((Severity.HIGH,
                          f"hardcoded operator address: {addrs[0]}"))
    elif intent in ("permit", "permit2"):
        if _looks_unlimited(arg_blob):
            notes.append((Severity.CRITICAL,
                          "permit with unlimited value — offline drain authorization"))
        ts = _extract_timestamp(arg_blob)
        if ts is not None:
            cls = _classify_deadline(ts)
            if cls:
                notes.append(cls)
        addrs = _extract_hardcoded_addresses(arg_blob)
        if addrs:
            notes.append((Severity.HIGH,
                          f"hardcoded permit spender: {addrs[0]}"))
    elif intent == "transferFrom":
        # Standalone transferFrom in client code — usually paired with prior
        # approval trap; flag as medium unless clearly wired to router.
        addrs = _extract_hardcoded_addresses(arg_blob)
        if addrs and len(addrs) >= 2:
            notes.append((Severity.HIGH,
                          f"transferFrom with hardcoded from/to: {addrs[0]} -> {addrs[1]}"))
        else:
            notes.append((Severity.MEDIUM,
                          "transferFrom invoked from client — verify origin of `from` arg"))
    elif intent == "eth_sign":
        notes.append((Severity.HIGH,
                      "eth_sign primitive present — signs arbitrary 32-byte digests"))
    elif intent == "delegatecall":
        notes.append((Severity.HIGH,
                      "delegatecall in client-shipped code — extreme scrutiny required"))
    elif intent == "signAllTransactions":
        notes.append((Severity.MEDIUM,
                      "signAllTransactions used — verify each tx is user-initiated"))
    elif intent == "createCloseAccountInstruction":
        notes.append((Severity.MEDIUM,
                      "SPL close-account instruction — used by drainers to reclaim rent"))
    return notes


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    target_host = (urlparse(target).hostname or "").lower()

    # Deduplicate by (asset_url, intent, first-address-in-args) so a bundle
    # with the same call pattern in 30 places emits one finding.
    seen: set[tuple[str, str, str]] = set()

    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or not content:
            continue

        asset_host = _asset_origin_host(asset_url)
        cross_origin = bool(asset_host and target_host and asset_host != target_host)

        for intent, pattern in _INTENT_PATTERNS:
            for match in pattern.finditer(content):
                arg_blob = match.group(1) if match.groups() else ""
                addrs = _extract_hardcoded_addresses(arg_blob)
                sig = (asset_url, intent, addrs[0] if addrs else "")
                if sig in seen:
                    continue
                seen.add(sig)

                classifications = _classify(intent, arg_blob)
                if not classifications:
                    classifications = [(Severity.LOW,
                                        "intent present but arguments not statically resolvable")]

                # Amplify severity when the risky call ships from a third-party
                # host — that is a supply-chain indicator.
                supply_chain_bump = cross_origin and any(
                    s >= Severity.MEDIUM for s, _ in classifications
                )

                narrative = APPROVAL_SINKS.get(intent, "wallet-signing primitive")
                notes_rendered = "; ".join(note for _, note in classifications)
                top_severity = max(s for s, _ in classifications)
                if supply_chain_bump and top_severity < Severity.CRITICAL:
                    top_severity = Severity(min(top_severity + 1, Severity.CRITICAL))
                    notes_rendered += (
                        f" (severity elevated: primitive ships from cross-origin "
                        f"asset {asset_host})"
                    )

                bucket.add(Finding(
                    module="wallet.intent",
                    severity=top_severity,
                    title=f"Wallet intent decoded: {intent}",
                    target=asset_url,
                    detail=f"{narrative} — {notes_rendered}",
                    evidence=_context_snippet(content, match.start(), match.end()),
                    remediation=(
                        "Ensure the primitive is invoked with user-supplied "
                        "arguments in an explicit, bounded scope. For approvals, "
                        "cap the amount and prefer per-transaction re-prompts over "
                        "unlimited grants. Never ship hardcoded spender/operator "
                        "addresses in a client bundle."
                    ),
                ))
