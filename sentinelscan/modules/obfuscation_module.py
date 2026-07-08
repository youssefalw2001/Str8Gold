"""JavaScript obfuscation detector.

Combines two orthogonal signals:

1. **Fingerprint match** — well-known tooling leaves recognizable trails
   (obfuscator.io numeric arrays, packer eval-wrapping, JSFuck, jscrambler).
2. **Entropy anomaly** — legitimate minified JS still has readable identifiers
   and low-entropy string tables. Heavily obfuscated code shows sustained
   high byte entropy and unusually long stretches of hex/unicode escapes.

Minification alone is not obfuscation. This module deliberately avoids
flagging plain minified bundles by combining lexical signals with entropy
above the noise floor for typical production JS (measured ~4.4-4.9 bits/byte
for compressed identifiers; obfuscated payloads run 5.4+).
"""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from ..findings import Finding, FindingBucket, Severity
from ..intel_data import OBFUSCATION_FINGERPRINTS


_MIN_INTERESTING_SIZE = 4096  # skip tiny inline scripts
_HEX_ESCAPE_WALL = re.compile(r"(?:\\x[0-9a-fA-F]{2}){40,}")
_UNICODE_ESCAPE_WALL = re.compile(r"(?:\\u[0-9a-fA-F]{4}){40,}")


def _shannon_entropy(sample: str) -> float:
    if not sample:
        return 0.0
    counts = Counter(sample)
    length = len(sample)
    entropy = 0.0
    for c in counts.values():
        p = c / length
        entropy -= p * math.log2(p)
    return entropy


def _sample_middle(text: str, window: int = 8192) -> str:
    """Sample from the middle to skip header banners and trailing sourcemap comments."""
    if len(text) <= window:
        return text
    start = (len(text) - window) // 2
    return text[start:start + window]


def _compiled_fingerprints():
    compiled = []
    for name, pattern, description in OBFUSCATION_FINGERPRINTS:
        try:
            compiled.append((name, re.compile(pattern), description))
        except re.error:
            continue
    return compiled


_COMPILED = _compiled_fingerprints()


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or len(content) < _MIN_INTERESTING_SIZE:
            continue

        # 1) Fingerprint pass — deterministic, high confidence
        fingerprint_hits: list[tuple[str, str, str]] = []
        for name, pattern, description in _COMPILED:
            m = pattern.search(content)
            if m:
                fingerprint_hits.append((name, description,
                                         content[max(0, m.start()-40):m.end()+40]))

        # 2) Escape-wall pass — string literals encoded as long hex/unicode runs
        wall_hits: list[str] = []
        if _HEX_ESCAPE_WALL.search(content):
            wall_hits.append("long \\xNN escape wall")
        if _UNICODE_ESCAPE_WALL.search(content):
            wall_hits.append("long \\uNNNN escape wall")

        # 3) Entropy pass — sustained high entropy across a stable window
        sample = _sample_middle(content)
        entropy = _shannon_entropy(sample)
        entropy_flag = entropy >= 5.35  # noise floor tuned for minified JS

        # Combine signals
        if fingerprint_hits:
            top_name, top_desc, top_snippet = fingerprint_hits[0]
            severity = Severity.HIGH
            if any(x in top_name for x in ("eval", "atob", "packer", "jscrambler")):
                severity = Severity.HIGH
            bucket.add(Finding(
                module="obfuscation.fingerprint",
                severity=severity,
                title=f"Obfuscation fingerprint: {top_desc}",
                target=asset_url,
                detail=(
                    f"Matched {len(fingerprint_hits)} fingerprint(s): "
                    f"{', '.join(name for name, _, _ in fingerprint_hits)}. "
                    f"Body entropy={entropy:.2f} bits/byte."
                ),
                evidence=top_snippet.replace("\n", " "),
                remediation=(
                    "Obfuscated production JS on a wallet-facing site is a strong "
                    "compromise indicator. Retrieve the source, diff against your "
                    "expected build output, and treat differences as hostile until "
                    "proven otherwise."
                ),
            ))
        elif wall_hits and entropy_flag:
            bucket.add(Finding(
                module="obfuscation.entropy",
                severity=Severity.MEDIUM,
                title="Obfuscation indicators via entropy + escape walls",
                target=asset_url,
                detail=(
                    f"Body entropy {entropy:.2f} bits/byte with "
                    f"{', '.join(wall_hits)}. Consistent with hand-obfuscated "
                    "payloads that avoid known-tool fingerprints."
                ),
                remediation=(
                    "Confirm this bundle came from your build pipeline. If it did "
                    "not, the site has been tampered with — treat as compromised."
                ),
            ))
