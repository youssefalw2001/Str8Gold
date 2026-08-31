"""Source map harvester and finding enrichment.

When JS bundles ship with accessible source maps, this module:

1. Parses the source map JSON (vlq-decoded mappings).
2. Extracts **original source file names** — exposing internal project
   structure (repo layout, component tree, API route naming).
3. If ``sourcesContent`` is embedded, surfaces the **original source code**
   so other modules (secrets, wallet-intent) can attribute findings to
   exact files and line numbers instead of opaque minified bundles.
4. Emits its own findings when sensitive path patterns appear in the
   original source list (e.g., ``/src/services/admin/``,
   ``/lib/wallet/signer.ts``, env-file references).

Design:
  * Operates on the ``assets["text"]`` dict populated by ``js_module``.
  * Source maps are identified by URL suffix (``.map``) or by the
    presence of ``"mappings"`` + ``"sources"`` keys in a JSON blob.
  * VLQ decoding is done inline (no external dep) — we only need
    line/column resolution, not full reconstruction.
  * The module exposes ``get_original_sources()`` which other modules
    can call post-harvest to get a mapping of
    ``{bundle_url: {original_path: original_content}}``.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

from ..findings import Finding, FindingBucket, Severity


# --- VLQ decoding (subset — we only need line/column for attribution) -----
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_B64_DECODE = {c: i for i, c in enumerate(_B64)}


def _decode_vlq(segment: str) -> list[int]:
    """Decode a single VLQ segment into a list of integers."""
    values: list[int] = []
    shift = 0
    value = 0
    for ch in segment:
        digit = _B64_DECODE.get(ch)
        if digit is None:
            continue
        value += (digit & 0x1F) << shift
        if digit & 0x20:
            shift += 5
        else:
            # Sign is in the lowest bit
            if value & 1:
                values.append(-(value >> 1))
            else:
                values.append(value >> 1)
            value = 0
            shift = 0
    return values


def _parse_mappings_to_source_lines(
    mappings: str,
    sources: list[str],
) -> dict[int, list[tuple[int, int]]]:
    """Parse source map mappings and return {source_idx: [(orig_line, gen_line)]}."""
    result: dict[int, list[tuple[int, int]]] = {}
    gen_line = 0
    source_idx = 0
    orig_line = 0
    orig_col = 0
    gen_col = 0

    for group in mappings.split(";"):
        gen_col = 0
        if group.strip():
            for segment in group.split(","):
                fields = _decode_vlq(segment)
                if len(fields) >= 4:
                    gen_col += fields[0]
                    source_idx += fields[1]
                    orig_line += fields[2]
                    orig_col += fields[3]
                    if 0 <= source_idx < len(sources):
                        result.setdefault(source_idx, []).append(
                            (orig_line, gen_line)
                        )
                elif len(fields) >= 1:
                    gen_col += fields[0]
        gen_line += 1

    return result


# --- Sensitive source path patterns ----------------------------------------
_SENSITIVE_SOURCE_PATTERNS: tuple[tuple[re.Pattern[str], str, Severity], ...] = (
    (re.compile(r"(?i)(?:^|/)\.env(?:\.[a-z]+)?$"),
     "Environment file reference in source map", Severity.HIGH),
    (re.compile(r"(?i)(?:^|/)(?:secret|private|credential|password|apikey|api[_-]?key)"),
     "Sensitive-named source file", Severity.MEDIUM),
    (re.compile(r"(?i)(?:^|/)(?:admin|internal|backoffice|dashboard/admin)"),
     "Internal/admin source path exposed", Severity.LOW),
    (re.compile(r"(?:^|/)node_modules/"),
     "node_modules dependency tree exposed", Severity.INFO),
    (re.compile(r"(?i)(?:^|/)(?:signer|signing|keypair|wallet[_-]?core|seed)"),
     "Wallet/signing source file exposed", Severity.MEDIUM),
    (re.compile(r"(?i)(?:^|/)(?:hardhat|foundry|anchor|truffle)\.config"),
     "Smart contract development config exposed", Severity.MEDIUM),
    (re.compile(r"(?i)(?:^|/)(?:migrations?|deploy|scripts?/deploy)"),
     "Deployment script paths exposed", Severity.LOW),
)


# --- Source content secret patterns (lighter than full secrets_module) ------
# v2.2.1: Tightened after field test showed 33/36 FPs from process.env.NODE_ENV.
# The env-var pattern now REQUIRES an inlined value (not just a reference).
# Standard build flags (NODE_ENV, BUILD_STAGE, etc.) are explicitly excluded.
_ENV_VAR_EXCLUSIONS = re.compile(
    r"(?i)process\.env\.(?:"
    r"NODE_ENV|BUILD_STAGE|NEXT_PUBLIC_\w+|GATSBY_\w+|APP_ENV|"
    r"REACT_APP_\w+|VITE_\w+|CYPRESS_\w+|CI|DEBUG|VERCEL|"
    r"npm_\w+|HOME|PATH|USER|SHELL|TERM"
    r")"
)

_SOURCE_SECRET_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Actual hardcoded values — key=value with a real secret string
    (re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token)\s*[:=]\s*['\"][a-zA-Z0-9_\-/+=]{16,}['\"]"),
     "Hardcoded secret/key in original source"),
    # Database connection strings with credentials embedded
    (re.compile(r"(?i)(?:mongodb|postgres|mysql|redis)://[^'\"\s]+:[^'\"\s@]+@[^'\"\s]+"),
     "Database connection string with credentials"),
    # AWS access keys (always real — these are never build flags)
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
     "AWS access key in source"),
    # Env vars with INLINED values (the value is right there, not a reference)
    # This matches: process.env.SECRET_KEY = "actual_value_here"
    # But NOT: if (process.env.NODE_ENV === 'development')
    (re.compile(r"(?i)process\.env\.([A-Z][A-Z0-9_]{2,})\s*(?:=|:)\s*['\"]([^'\"]{16,})['\"]"),
     "Environment variable with inlined value"),
)


# --- Public interface used by other modules for attribution -----------------
# Populated by run() — other modules can import and read after phase 3.
# Lock-free: each target_host key is only written by the task that owns it.
_EXTRACTED_SOURCES: dict[str, dict[str, dict[str, str]]] = {}


def get_original_sources(target: str | None = None) -> dict[str, dict[str, str]]:
    """Return {bundle_url: {original_path: original_content}}.

    If *target* is given, only return sources for that target's scan.
    Only populated after run() has executed. Content is only available
    when sourcesContent is embedded in the map.
    """
    if target is not None:
        return _EXTRACTED_SOURCES.get(target, {})
    # Legacy: merge all (only safe for single-target scans)
    merged: dict[str, dict[str, str]] = {}
    for per_target in _EXTRACTED_SOURCES.values():
        merged.update(per_target)
    return merged


def get_source_attribution(
    bundle_url: str,
    char_offset: int,
    assets: dict[str, Any],
) -> str | None:
    """Given a character offset in a bundle, attempt to resolve to original file.

    Returns a string like "src/services/wallet.ts:42" or None.
    """
    # Find the corresponding source map
    map_url = bundle_url + ".map"
    map_content = assets.get("text", {}).get(map_url)
    if not map_content:
        # Try alternate — check if any .map URL references this bundle
        for url, content in assets.get("text", {}).items():
            if url.endswith(".map") and isinstance(content, str):
                try:
                    data = json.loads(content)
                    file_ref = data.get("file", "")
                    if file_ref and file_ref in bundle_url:
                        map_content = content
                        break
                except (ValueError, json.JSONDecodeError):
                    continue
    if not map_content:
        return None

    try:
        data = json.loads(map_content)
    except (ValueError, json.JSONDecodeError):
        return None

    sources = data.get("sources") or []
    mappings = data.get("mappings", "")
    if not sources or not mappings:
        return None

    # Convert char_offset to line number in the bundle
    bundle_content = assets.get("text", {}).get(bundle_url, "")
    if not bundle_content:
        return None
    target_line = bundle_content[:char_offset].count("\n")

    # Find the mapping entry closest to our target line
    source_line_map = _parse_mappings_to_source_lines(mappings, sources)
    best_source: str | None = None
    best_orig_line: int = 0
    best_distance: int = 999999

    for src_idx, entries in source_line_map.items():
        for orig_line, gen_line in entries:
            distance = abs(gen_line - target_line)
            if distance < best_distance:
                best_distance = distance
                best_source = sources[src_idx] if src_idx < len(sources) else None
                best_orig_line = orig_line

    if best_source and best_distance < 5:
        return f"{best_source}:{best_orig_line + 1}"
    return None


# --- Main entry point -------------------------------------------------------
async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    """Parse all source maps in assets, emit findings, populate attribution data."""
    global _EXTRACTED_SOURCES

    # Per-target isolated storage — no cross-target leakage in concurrent scans
    target_sources: dict[str, dict[str, str]] = {}
    _EXTRACTED_SOURCES[target] = target_sources

    target_host = (urlparse(target).hostname or "").lower()
    maps_found = 0
    total_sources_exposed = 0

    for asset_url, content in list(assets.get("text", {}).items()):
        if not isinstance(content, str):
            continue

        # Identify source maps by URL or content shape
        is_map = asset_url.endswith(".map")
        if not is_map:
            # Could be an inline source map or mis-named — check structure
            if not (content.lstrip().startswith("{") and '"mappings"' in content[:500]):
                continue

        try:
            data = json.loads(content)
        except (ValueError, json.JSONDecodeError):
            continue

        sources = data.get("sources")
        if not isinstance(sources, list) or not sources:
            continue

        mappings = data.get("mappings", "")
        sources_content = data.get("sourcesContent") or []
        source_root = data.get("sourceRoot", "")

        maps_found += 1
        total_sources_exposed += len(sources)

        # Determine which bundle this map belongs to
        bundle_url = asset_url.removesuffix(".map") if is_map else asset_url
        file_ref = data.get("file", "")

        # Store extracted sources for attribution
        extracted: dict[str, str] = {}
        for i, src_path in enumerate(sources):
            full_path = source_root + src_path if source_root else src_path
            if i < len(sources_content) and isinstance(sources_content[i], str):
                extracted[full_path] = sources_content[i]
        if extracted:
            target_sources[bundle_url] = extracted

        # --- Finding: project structure exposure ---
        # Filter out node_modules for the structure report
        non_nm_sources = [s for s in sources if "node_modules" not in s]
        if non_nm_sources:
            # Extract likely project root from common prefixes
            sample = non_nm_sources[:20]
            # Show the most interesting paths
            interesting = sorted(non_nm_sources, key=len)[:10]
            path_preview = "\n".join(f"  {p}" for p in interesting[:8])
            if len(non_nm_sources) > 8:
                path_preview += f"\n  ... and {len(non_nm_sources) - 8} more"

            bucket.add(Finding(
                module="sourcemap.structure",
                severity=Severity.MEDIUM,
                title=f"Source map exposes {len(non_nm_sources)} original source paths",
                target=asset_url,
                detail=(
                    f"The source map for {file_ref or bundle_url} is publicly "
                    f"accessible and reveals the project's internal file structure "
                    f"({len(sources)} total entries, {len(non_nm_sources)} app sources).\n"
                    f"Sample paths:\n{path_preview}"
                ),
                remediation=(
                    "Remove source maps from production deployments. If needed "
                    "for error monitoring, serve them from authenticated endpoints "
                    "(e.g., Sentry artifact upload) rather than public URLs."
                ),
            ))

        # --- Finding: sensitive source paths ---
        reported_patterns: set[str] = set()
        for src_path in sources:
            full_path = source_root + src_path if source_root else src_path
            for pattern, desc, sev in _SENSITIVE_SOURCE_PATTERNS:
                if pattern.search(full_path):
                    # Deduplicate by pattern description
                    key = f"{asset_url}:{desc}"
                    if key in reported_patterns:
                        continue
                    reported_patterns.add(key)
                    bucket.add(Finding(
                        module="sourcemap.sensitive_path",
                        severity=sev,
                        title=desc,
                        target=asset_url,
                        detail=f"Source map contains path: `{full_path}`",
                        evidence=full_path,
                        remediation=(
                            "Strip source maps from production. Sensitive paths "
                            "reveal internal architecture and may guide attackers "
                            "toward high-value targets."
                        ),
                    ))
                    break  # One finding per path

        # --- Finding: secrets in sourcesContent ---
        if sources_content:
            secrets_found: set[str] = set()
            for i, src_content in enumerate(sources_content):
                if not isinstance(src_content, str) or not src_content:
                    continue
                src_path = sources[i] if i < len(sources) else f"source[{i}]"
                # Skip node_modules — too noisy and usually no real secrets
                if "node_modules" in src_path:
                    continue
                for pattern, desc in _SOURCE_SECRET_HINTS:
                    for match in pattern.finditer(src_content):
                        # v2.2.1: Skip standard build-time env var references
                        # These are NOT secrets — they're framework flags
                        matched_text = match.group(0)
                        if "process.env" in matched_text:
                            if _ENV_VAR_EXCLUSIONS.search(matched_text):
                                continue
                            # Also skip bare comparisons (no inlined value)
                            # e.g., process.env.NODE_ENV === 'development'
                            ctx_after = src_content[match.end():match.end()+30]
                            if any(op in ctx_after for op in ('===', '!==', '==', '!=')):
                                continue
                        # Deduplicate
                        key = f"{src_path}:{desc}:{match.group(0)[:30]}"
                        if key in secrets_found:
                            continue
                        secrets_found.add(key)
                        # Get line number
                        line_num = src_content[:match.start()].count("\n") + 1
                        context = src_content[
                            max(0, match.start() - 40):match.end() + 40
                        ].replace("\n", " ")
                        bucket.add(Finding(
                            module="sourcemap.secret",
                            severity=Severity.HIGH,
                            title=f"{desc}: {src_path}:{line_num}",
                            target=asset_url,
                            detail=(
                                f"Original source `{src_path}` line {line_num} "
                                f"contains what appears to be a hardcoded secret "
                                f"or credential. Because sourcesContent is embedded, "
                                f"the full original source is publicly readable."
                            ),
                            evidence=context[:200],
                            remediation=(
                                "1. Rotate the exposed credential immediately.\n"
                                "2. Remove source maps from production.\n"
                                "3. Move secrets to environment variables loaded "
                                "server-side."
                            ),
                        ))

    # Summary finding if source maps were found
    if maps_found > 0:
        bucket.add(Finding(
            module="sourcemap",
            severity=Severity.INFO,
            title=f"Source maps analyzed: {maps_found} map(s), {total_sources_exposed} source entries",
            target=target,
            detail=(
                f"The sourcemap module parsed {maps_found} accessible source map(s) "
                f"exposing {total_sources_exposed} total source file references. "
                f"Original source content was {'available' if target_sources else 'not embedded'}."
            ),
        ))
