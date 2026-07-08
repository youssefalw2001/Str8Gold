"""Identifier entropy analysis — catches custom obfuscation below Shannon threshold.

The obfuscation_module uses byte-level Shannon entropy (threshold 5.35 bits/byte)
and known-tool fingerprints. A custom obfuscator that:
  - Avoids _0x prefix patterns
  - Doesn't use eval(atob())
  - Mixes readable padding into the code

...can sit at 4.9-5.2 bits/byte and sail through undetected.

This module attacks the problem from a different angle: **identifier entropy**.
Even custom obfuscators produce identifiers that are statistically different
from human-written code:

  - Real code: descriptive names (handleClick, userBalance, tokenAddress)
  - Minified: short but patterned (a, b, c, aa, ab, ... from Terser/esbuild)
  - Obfuscated: random-looking (a1b2c, x9zQ, kL3m, ...)

We measure:
  1. Identifier length distribution (obfuscated clusters at 2-5 chars)
  2. Consonant/vowel ratio (English identifiers have ~60% consonants;
     obfuscated tend toward 70-80% because random chars skew consonant-heavy)
  3. Digit-in-identifier ratio (obfuscated identifiers often mix digits
     where human-written code uses camelCase boundaries)
  4. Unique identifier ratio (obfuscated code reuses short names heavily)
  5. Sequential character patterns (a1, a2, a3 vs meaningful progression)

These signals combine to detect obfuscation that byte-entropy alone misses.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from ..findings import Finding, FindingBucket, Severity


_MIN_FILE_SIZE = 8192  # Skip tiny files
_MIN_IDENTIFIERS = 50  # Need enough samples for statistics

# Extract JavaScript identifiers (variable names, function names, etc.)
# Skip: keywords, known globals, common library names
_IDENTIFIER_RE = re.compile(
    r"\b([a-zA-Z_$][a-zA-Z0-9_$]{1,30})\b"
)

# JS keywords and common globals to exclude
_KEYWORDS = frozenset({
    "abstract", "arguments", "await", "boolean", "break", "byte", "case",
    "catch", "char", "class", "const", "continue", "debugger", "default",
    "delete", "do", "double", "else", "enum", "eval", "export", "extends",
    "false", "final", "finally", "float", "for", "function", "goto", "if",
    "implements", "import", "in", "instanceof", "int", "interface", "let",
    "long", "native", "new", "null", "of", "package", "private", "protected",
    "public", "return", "short", "static", "super", "switch", "synchronized",
    "this", "throw", "throws", "transient", "true", "try", "typeof",
    "undefined", "var", "void", "volatile", "while", "with", "yield",
    "async", "from", "get", "set", "constructor", "prototype",
    # Common globals
    "window", "document", "console", "Math", "JSON", "Object", "Array",
    "String", "Number", "Boolean", "Date", "RegExp", "Error", "Map", "Set",
    "Promise", "Symbol", "Proxy", "Reflect", "WeakMap", "WeakSet",
    "parseInt", "parseFloat", "isNaN", "isFinite", "encodeURI",
    "decodeURI", "encodeURIComponent", "decodeURIComponent",
    "setTimeout", "setInterval", "clearTimeout", "clearInterval",
    "fetch", "XMLHttpRequest", "WebSocket", "Worker",
    "Uint8Array", "Int8Array", "Uint16Array", "Int16Array",
    "Uint32Array", "Int32Array", "Float32Array", "Float64Array",
    "ArrayBuffer", "DataView", "Buffer", "BigInt",
    "require", "module", "exports", "global", "process",
    "length", "push", "pop", "shift", "unshift", "slice", "splice",
    "map", "filter", "reduce", "forEach", "find", "some", "every",
    "indexOf", "includes", "join", "split", "replace", "match",
    "toString", "valueOf", "hasOwnProperty", "keys", "values", "entries",
    "then", "catch", "finally", "resolve", "reject",
    "addEventListener", "removeEventListener", "querySelector",
    "querySelectorAll", "getElementById", "createElement",
    "appendChild", "removeChild", "innerHTML", "textContent",
    "style", "className", "classList", "setAttribute", "getAttribute",
    "apply", "call", "bind", "assign", "create", "defineProperty",
    "freeze", "seal", "preventExtensions", "getOwnPropertyNames",
    "getPrototypeOf", "setPrototypeOf",
})

# Known library/framework identifiers (minifiers use these, not obfuscation)
_MINIFIER_PATTERNS = re.compile(
    r"^(?:"
    r"[a-z]$|"           # Single letter (Terser output)
    r"[a-z]{2}$|"        # Two letters (Terser output)
    r"_[a-z]$|"          # _a, _b (esbuild)
    r"__[a-z]$|"         # __a, __b (webpack)
    r"[A-Z][a-z]+$"      # PascalCase single word (React components)
    r")"
)

_VOWELS = frozenset("aeiouAEIOU")


def _extract_identifiers(content: str) -> list[str]:
    """Extract non-keyword identifiers from JS content."""
    # Sample from middle to avoid license headers / sourcemap comments
    if len(content) > 50000:
        start = len(content) // 4
        sample = content[start:start + 30000]
    else:
        sample = content

    identifiers = []
    for m in _IDENTIFIER_RE.finditer(sample):
        name = m.group(1)
        if name.lower() in _KEYWORDS:
            continue
        if name.startswith("__") and name.endswith("__"):
            continue  # dunder-style, skip
        identifiers.append(name)
    return identifiers


def _consonant_ratio(identifier: str) -> float:
    """Ratio of consonant letters to total letters."""
    letters = [c for c in identifier if c.isalpha()]
    if not letters:
        return 0.5
    consonants = sum(1 for c in letters if c not in _VOWELS)
    return consonants / len(letters)


def _digit_ratio(identifier: str) -> float:
    """Ratio of digits to total chars."""
    if not identifier:
        return 0.0
    return sum(1 for c in identifier if c.isdigit()) / len(identifier)


def _analyze_identifiers(identifiers: list[str]) -> dict[str, float]:
    """Compute statistical features of identifier distribution."""
    if not identifiers:
        return {}

    lengths = [len(i) for i in identifiers]
    unique = set(identifiers)

    # Length statistics
    avg_length = sum(lengths) / len(lengths)
    short_ratio = sum(1 for l in lengths if l <= 4) / len(lengths)

    # Consonant/vowel analysis
    consonant_ratios = [_consonant_ratio(i) for i in identifiers if len(i) > 2]
    avg_consonant = (
        sum(consonant_ratios) / len(consonant_ratios)
        if consonant_ratios else 0.6
    )

    # Digit mixing
    digit_ratios = [_digit_ratio(i) for i in identifiers if len(i) > 2]
    avg_digit_ratio = (
        sum(digit_ratios) / len(digit_ratios) if digit_ratios else 0.0
    )

    # Uniqueness (obfuscated code reuses short names heavily)
    uniqueness = len(unique) / len(identifiers)

    # Entropy of identifier character distribution
    all_chars = "".join(identifiers)
    if all_chars:
        counts = Counter(all_chars)
        total = len(all_chars)
        char_entropy = -sum(
            (c / total) * math.log2(c / total)
            for c in counts.values()
        )
    else:
        char_entropy = 0.0

    # Sequential pattern detection (a1, a2, a3, b1, b2, ...)
    sequential = 0
    sorted_ids = sorted(unique)
    for i in range(1, len(sorted_ids)):
        prev, curr = sorted_ids[i - 1], sorted_ids[i]
        if (len(prev) == len(curr) and len(prev) <= 4 and
                prev[:-1] == curr[:-1]):
            sequential += 1
    seq_ratio = sequential / max(1, len(unique))

    # Minified vs obfuscated: minified code uses predictable patterns
    minifier_count = sum(
        1 for i in unique if _MINIFIER_PATTERNS.match(i)
    )
    minifier_ratio = minifier_count / max(1, len(unique))

    return {
        "avg_length": avg_length,
        "short_ratio": short_ratio,
        "avg_consonant": avg_consonant,
        "avg_digit_ratio": avg_digit_ratio,
        "uniqueness": uniqueness,
        "char_entropy": char_entropy,
        "seq_ratio": seq_ratio,
        "minifier_ratio": minifier_ratio,
        "total_identifiers": len(identifiers),
        "unique_identifiers": len(unique),
    }


def _is_obfuscated(stats: dict[str, float]) -> tuple[bool, list[str]]:
    """Determine if identifier statistics indicate obfuscation.

    Returns (is_obfuscated, list_of_signals).
    Uses a scoring system — 3+ signals = obfuscated.
    """
    signals: list[str] = []
    score = 0

    # Signal 1: Very short identifiers dominate (>70% are ≤4 chars)
    # but NOT matching minifier patterns (which would indicate normal Terser)
    if stats["short_ratio"] > 0.70 and stats["minifier_ratio"] < 0.40:
        signals.append(
            f"short identifiers dominate ({stats['short_ratio']:.0%} ≤4 chars) "
            f"but don't match minifier patterns"
        )
        score += 1

    # Signal 2: High consonant ratio (>72%) indicates random char mixing
    if stats["avg_consonant"] > 0.72:
        signals.append(
            f"consonant ratio {stats['avg_consonant']:.2f} exceeds "
            "human-written code threshold (0.60-0.68)"
        )
        score += 1

    # Signal 3: High digit mixing in identifiers (>8%)
    if stats["avg_digit_ratio"] > 0.08:
        signals.append(
            f"digit-in-identifier ratio {stats['avg_digit_ratio']:.2f} "
            "indicates generated/random names"
        )
        score += 1

    # Signal 4: Low identifier diversity with many short names
    if stats["uniqueness"] < 0.25 and stats["avg_length"] < 5:
        signals.append(
            f"low identifier diversity ({stats['uniqueness']:.2f}) "
            "with short avg length — heavy reuse of generated names"
        )
        score += 1

    # Signal 5: High sequential patterns (a1, a2, a3, b1, b2, ...)
    if stats["seq_ratio"] > 0.15:
        signals.append(
            f"sequential naming pattern ratio {stats['seq_ratio']:.2f} "
            "— counter-based name generation"
        )
        score += 1

    # Signal 6: Character entropy is unusually uniform (4.0-4.8)
    # Obfuscated identifiers use the alphabet more uniformly than English
    if 4.0 <= stats["char_entropy"] <= 4.8 and stats["avg_length"] < 6:
        signals.append(
            f"identifier character entropy {stats['char_entropy']:.2f} "
            "with short names — uniform distribution (not English)"
        )
        score += 1

    return score >= 3, signals


def _context_snippet(content: str, offset: int, radius: int = 200) -> str:
    a = max(0, offset - radius)
    b = min(len(content), offset + radius)
    return content[a:b].replace("\n", " ").replace("\r", " ")


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or len(content) < _MIN_FILE_SIZE:
            continue

        # Skip source maps (they're not executable)
        if asset_url.endswith(".map"):
            continue
        if content.lstrip().startswith("{") and '"mappings"' in content[:500]:
            continue

        identifiers = _extract_identifiers(content)
        if len(identifiers) < _MIN_IDENTIFIERS:
            continue

        stats = _analyze_identifiers(identifiers)
        if not stats:
            continue

        is_obf, signals = _is_obfuscated(stats)
        if not is_obf:
            continue

        # Determine severity based on signal count and wallet context
        has_wallet = bool(re.search(
            r"(?i)(?:ethereum|solana|wallet|approve|permit|sign|transfer)",
            content[:5000],
        ))
        severity = Severity.HIGH if has_wallet else Severity.MEDIUM

        signal_text = "\n".join(f"  • {s}" for s in signals)
        bucket.add(Finding(
            module="obfuscation.identifiers",
            severity=severity,
            title="Custom obfuscation detected via identifier analysis",
            target=asset_url,
            detail=(
                f"Identifier analysis reveals {len(signals)} obfuscation signals "
                f"across {stats['total_identifiers']} sampled identifiers "
                f"({stats['unique_identifiers']} unique):\n{signal_text}\n"
                "This file uses non-standard obfuscation that evades known-tool "
                "fingerprints and stays below byte-entropy thresholds."
            ),
            evidence=(
                f"Stats: avg_len={stats['avg_length']:.1f} "
                f"short%={stats['short_ratio']:.0%} "
                f"consonant={stats['avg_consonant']:.2f} "
                f"digits={stats['avg_digit_ratio']:.2f} "
                f"unique={stats['uniqueness']:.2f} "
                f"entropy={stats['char_entropy']:.2f}"
            ),
            remediation=(
                "This code is actively hiding its behavior. Retrieve the "
                "original source from your build pipeline and diff. If the "
                "obfuscation was not applied by your own build tool, treat "
                "the deployment as compromised."
            ),
        ))
