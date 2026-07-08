"""Bundle dependency audit.

Extracts package names and version strings from webpack / Vite / Rollup
bundles and source maps, then cross-references against the curated
``VULNERABLE_PACKAGES`` database.

Sources of package identity:

1. Source map ``sources`` array entries containing ``node_modules/<pkg>/…``.
2. Package version banners of the form ``@scope/pkg v1.2.3`` or
   ``pkg@1.2.3`` that many libraries leave in their preamble.
3. Well-known runtime version markers (e.g. ``ethers.version``,
   ``web3.version.api``, ``Solana Web3.js v1.87.5``).

Matching a package name without a version is reported at LOW to help
operators inventory their supply chain; matching a name + version at or
below the known-bad ceiling is reported at HIGH.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..findings import Finding, FindingBucket, Severity
from ..intel_data import VULNERABLE_PACKAGES


_PKG_FROM_NODE_MODULES = re.compile(
    r"node_modules[/\\](@[a-z0-9][\w.\-]*[/\\][a-z0-9][\w.\-]*|[a-z0-9][\w.\-]*)",
    re.IGNORECASE,
)

# Common preamble patterns like:  "/*!\n * pkg@1.2.3"  or  "pkg v1.2.3"
_VERSION_BANNER = re.compile(
    r"(?P<pkg>@?[a-z][\w./\-]+)\s*[v@]\s*(?P<ver>\d+\.\d+\.\d+(?:[\-+][\w.\-]+)?)",
    re.IGNORECASE,
)

_RUNTIME_MARKERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"['\"]ethers['\"]\s*:\s*['\"](\d+\.\d+\.\d+)"), "ethers"),
    (re.compile(r"ethers\.version\s*[:=]\s*['\"]?(\d+\.\d+\.\d+)"), "ethers"),
    (re.compile(r"web3\.version(?:\.api)?\s*[:=]\s*['\"]?(\d+\.\d+\.\d+)"), "web3"),
    (re.compile(r"@solana/web3\.js\s*[v@]?(\d+\.\d+\.\d+)"), "@solana/web3.js"),
    (re.compile(r"@walletconnect/(?:web3-provider|client)\s*[v@]?(\d+\.\d+\.\d+)"),
     "@walletconnect/web3-provider"),
    (re.compile(r"axios/(\d+\.\d+\.\d+)"), "axios"),
    (re.compile(r"lodash\s*[v@]?(\d+\.\d+\.\d+)"), "lodash"),
)


def _version_le(a: str, b: str) -> bool:
    """Return True if version `a` is <= `b` (SemVer-ish, ignoring pre-release)."""
    def to_tuple(v: str) -> tuple[int, ...]:
        core = v.split("-")[0].split("+")[0]
        parts = []
        for p in core.split("."):
            try:
                parts.append(int(p))
            except ValueError:
                parts.append(0)
        return tuple(parts + [0, 0])[:3]
    return to_tuple(a) <= to_tuple(b)


def _extract_from_source_map(text: str) -> set[str]:
    """Parse source map JSON for node_modules paths — returns package names."""
    packages: set[str] = set()
    try:
        doc = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return packages
    sources = doc.get("sources") if isinstance(doc, dict) else None
    if not isinstance(sources, list):
        return packages
    for src in sources:
        if not isinstance(src, str):
            continue
        m = _PKG_FROM_NODE_MODULES.search(src)
        if m:
            packages.add(m.group(1).replace("\\", "/"))
    return packages


def _find_versioned_packages(text: str) -> dict[str, str]:
    """Best-effort extraction of ``pkg@version`` pairs from bundle text."""
    found: dict[str, str] = {}
    for match in _VERSION_BANNER.finditer(text):
        pkg = match.group("pkg").lower()
        ver = match.group("ver")
        if pkg in VULNERABLE_PACKAGES:
            existing = found.get(pkg)
            if existing is None or _version_le(ver, existing):
                found[pkg] = ver

    for pattern, pkg_name in _RUNTIME_MARKERS:
        for m in pattern.finditer(text):
            ver = m.group(1)
            existing = found.get(pkg_name)
            if existing is None or _version_le(ver, existing):
                found[pkg_name] = ver

    return found


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    seen_pkgs: set[str] = set()
    seen_vuln: set[tuple[str, str]] = set()

    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or not content:
            continue

        # 1) Source-map derived package inventory
        if content.lstrip().startswith("{") and '"sources"' in content[:2048]:
            for pkg in _extract_from_source_map(content):
                seen_pkgs.add(pkg)
                if pkg in VULNERABLE_PACKAGES and pkg not in seen_vuln:
                    max_bad, advisory, notes = VULNERABLE_PACKAGES[pkg]
                    seen_vuln.add((pkg, ""))
                    bucket.add(Finding(
                        module="deps.inventory",
                        severity=Severity.LOW,
                        title=f"Vulnerable package present in bundle (version unknown): {pkg}",
                        target=asset_url,
                        detail=(
                            f"Source map references `{pkg}`. Advisory {advisory}: "
                            f"{notes} If installed version is <= {max_bad} the "
                            "site is affected."
                        ),
                        remediation=(
                            f"Verify the installed version of `{pkg}` in your "
                            f"lockfile; upgrade past {max_bad} if affected."
                        ),
                    ))

        # 2) Bundle-embedded versioned packages
        for pkg, ver in _find_versioned_packages(content).items():
            key = (pkg, ver)
            if key in seen_vuln:
                continue
            seen_vuln.add(key)
            if pkg not in VULNERABLE_PACKAGES:
                continue
            max_bad, advisory, notes = VULNERABLE_PACKAGES[pkg]
            if _version_le(ver, max_bad):
                bucket.add(Finding(
                    module="deps.vulnerable",
                    severity=Severity.HIGH,
                    title=f"Vulnerable dependency: {pkg}@{ver}",
                    target=asset_url,
                    detail=(
                        f"Advisory {advisory}: {notes} Detected version {ver} "
                        f"is at or below the last-known-bad ceiling {max_bad}."
                    ),
                    evidence=f"{pkg} v{ver}",
                    remediation=(
                        f"Upgrade `{pkg}` past {max_bad}, rebuild, and redeploy. "
                        "Add a supply-chain gate (Socket, Snyk, npm audit) to CI."
                    ),
                    references=(f"https://github.com/advisories/{advisory}",)
                    if advisory.startswith("GHSA") else (),
                ))
