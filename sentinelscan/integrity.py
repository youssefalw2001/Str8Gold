"""Bundle integrity baseline.

Snapshots the SHA-256 of every JS/JSON/HTML asset harvested for a target
and stores it as a baseline. On subsequent scans, any drift emits a
HIGH-severity ``integrity.drift`` finding.

This is the tool that catches a live supply-chain compromise in the
window between "attacker injects drainer into your bundle" and "user
signs the drained approval". If you run this every 15 minutes in cron
and pipe the result to the webhook notifier, the entire industry's
biggest failure mode has a 15-minute mean-time-to-detection.

Baseline schema (JSON on disk):

  {
    "version": 1,
    "created_at": <unix_ts>,
    "updated_at": <unix_ts>,
    "targets": {
      "<target_url>": {
        "assets": {
          "<asset_url>": {
            "sha256": "<hex>",
            "size":   <int>,
            "first_seen": <unix_ts>,
            "last_seen":  <unix_ts>
          }, ...
        }
      }, ...
    }
  }

Drift categories:
  * ``changed``  — asset URL present in baseline, hash differs
  * ``added``    — asset URL not in baseline (new dependency)
  * ``removed``  — asset URL in baseline, missing from current scan
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .findings import Finding, FindingBucket, Severity


BASELINE_SCHEMA_VERSION = 1


# ---- Ignore list --------------------------------------------------------
# Extensions we hash. Everything else (images, fonts, video) is skipped —
# they are neither executable nor a meaningful supply-chain surface.
_HASHABLE_SUFFIXES = (".js", ".mjs", ".json", ".html", ".htm", ".css", ".map")

# Extensions we explicitly skip (media, fonts, archives — neither
# executable nor a supply-chain surface).
_UNHASHABLE_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg",
    ".zip", ".tar", ".gz", ".7z", ".rar",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
)


def _is_hashable(url: str) -> bool:
    """True if the asset at `url` is executable/config/HTML we should hash.

    Root pages, SPA routes, and any path ending in a hashable extension
    qualify. Media / font / archive files never do.
    """
    parsed = urlparse(url.split("#")[0])
    path = parsed.path.lower()
    if path.endswith(_UNHASHABLE_SUFFIXES):
        return False
    if path.endswith(_HASHABLE_SUFFIXES):
        return True
    # Empty path (e.g. https://example.com) or trailing slash → root page
    if not path or path.endswith("/"):
        return True
    # Extensionless path components are usually SPA routes / HTML endpoints.
    tail = path.rsplit("/", 1)[-1]
    if "." not in tail:
        return True
    return False


def _sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


# ---- Baseline store -----------------------------------------------------
@dataclass(slots=True)
class AssetRecord:
    sha256: str
    size: int
    first_seen: int
    last_seen: int

    def to_dict(self) -> dict:
        return {
            "sha256": self.sha256,
            "size": self.size,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "AssetRecord":
        return cls(
            sha256=str(data.get("sha256", "")),
            size=int(data.get("size", 0)),
            first_seen=int(data.get("first_seen", 0)),
            last_seen=int(data.get("last_seen", 0)),
        )


class BaselineStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.created_at = 0
        self.updated_at = 0
        # target_url -> asset_url -> AssetRecord
        self._records: dict[str, dict[str, AssetRecord]] = {}

    # -- Persistence --
    def load(self) -> bool:
        if not self.path.exists():
            return False
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return False
        if not isinstance(data, dict):
            return False
        if data.get("version") != BASELINE_SCHEMA_VERSION:
            return False
        self.created_at = int(data.get("created_at", 0))
        self.updated_at = int(data.get("updated_at", 0))
        raw_targets = data.get("targets") or {}
        if not isinstance(raw_targets, dict):
            return False
        for target, block in raw_targets.items():
            if not isinstance(block, dict):
                continue
            assets = block.get("assets") or {}
            if not isinstance(assets, dict):
                continue
            self._records[target] = {
                a: AssetRecord.from_dict(v)
                for a, v in assets.items() if isinstance(v, dict)
            }
        return True

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": BASELINE_SCHEMA_VERSION,
            "created_at": self.created_at or int(time.time()),
            "updated_at": int(time.time()),
            "targets": {
                target: {
                    "assets": {a: r.to_dict() for a, r in assets.items()},
                }
                for target, assets in self._records.items()
            },
        }
        self.path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # -- Query / mutation --
    def has_target(self, target: str) -> bool:
        return target in self._records

    def get_asset(self, target: str, asset_url: str) -> AssetRecord | None:
        return self._records.get(target, {}).get(asset_url)

    def upsert(self, target: str, asset_url: str, sha256: str, size: int) -> None:
        now = int(time.time())
        self._records.setdefault(target, {})
        existing = self._records[target].get(asset_url)
        if existing is None:
            self._records[target][asset_url] = AssetRecord(
                sha256=sha256, size=size, first_seen=now, last_seen=now,
            )
        else:
            existing.sha256 = sha256
            existing.size = size
            existing.last_seen = now

    def asset_urls(self, target: str) -> set[str]:
        return set(self._records.get(target, {}).keys())


# ---- Compare + report ---------------------------------------------------
@dataclass(slots=True)
class DriftReport:
    changed: list[tuple[str, str, str]]   # (asset_url, old_hash, new_hash)
    added: list[tuple[str, str]]          # (asset_url, new_hash)
    removed: list[str]                    # asset_url

    def has_drift(self) -> bool:
        return bool(self.changed or self.added or self.removed)


def compare_target(
    target: str,
    assets: dict[str, Any],
    store: BaselineStore,
) -> DriftReport:
    current_hashes: dict[str, tuple[str, int]] = {}
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(asset_url, str) or not isinstance(content, str):
            continue
        if not _is_hashable(asset_url):
            continue
        current_hashes[asset_url] = (_sha256_of(content), len(content))

    baseline_urls = store.asset_urls(target)
    current_urls = set(current_hashes.keys())

    changed: list[tuple[str, str, str]] = []
    for url in current_urls & baseline_urls:
        old = store.get_asset(target, url)
        new_hash, _ = current_hashes[url]
        if old is not None and old.sha256 != new_hash:
            changed.append((url, old.sha256, new_hash))

    added = [(u, current_hashes[u][0]) for u in current_urls - baseline_urls]
    removed = sorted(baseline_urls - current_urls)

    return DriftReport(changed=changed, added=added, removed=removed)


def apply_findings(
    target: str, drift: DriftReport, bucket: FindingBucket, is_first_run: bool,
) -> None:
    """Emit findings for a drift report. First-run has no drift by definition."""
    if is_first_run:
        return

    for asset_url, old_hash, new_hash in drift.changed:
        bucket.add(Finding(
            module="integrity.drift",
            severity=Severity.HIGH,
            title=f"Bundle integrity drift: {asset_url.rsplit('/', 1)[-1]}",
            target=asset_url,
            detail=(
                f"Asset hash changed since baseline. Old sha256={old_hash[:16]}… "
                f"new sha256={new_hash[:16]}… If you did not deploy, this is "
                "a supply-chain compromise indicator."
            ),
            evidence=f"{old_hash} -> {new_hash}",
            remediation=(
                "Compare the current bundle against your expected build output. "
                "If the drift is unexplained, take the deployment offline, "
                "rotate deploy credentials, audit CI artifacts, and check what "
                "transactions the site has requested since the drift window."
            ),
        ))

    for asset_url, new_hash in drift.added:
        bucket.add(Finding(
            module="integrity.added",
            severity=Severity.MEDIUM,
            title=f"New asset shipped since baseline: {asset_url.rsplit('/', 1)[-1]}",
            target=asset_url,
            detail=(
                f"Asset URL not present in the baseline. sha256={new_hash[:16]}… "
                "New assets are not inherently malicious but they widen the "
                "supply-chain surface and warrant review."
            ),
            remediation=(
                "Confirm this file was expected in the deploy. If it originated "
                "from a third party (CDN, widget, analytics), re-audit that "
                "origin's threat surface."
            ),
        ))

    for asset_url in drift.removed:
        bucket.add(Finding(
            module="integrity.removed",
            severity=Severity.LOW,
            title=f"Asset removed since baseline: {asset_url.rsplit('/', 1)[-1]}",
            target=asset_url,
            detail=(
                "Asset in the baseline is no longer reachable. Usually benign "
                "(refactor, code split, cache-bust), but worth confirming."
            ),
        ))


def update_baseline(
    target: str, assets: dict[str, Any], store: BaselineStore,
) -> int:
    """Write current hashes to the baseline. Returns count of assets stored."""
    count = 0
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(asset_url, str) or not isinstance(content, str):
            continue
        if not _is_hashable(asset_url):
            continue
        store.upsert(target, asset_url, _sha256_of(content), len(content))
        count += 1
    if not store.created_at:
        store.created_at = int(time.time())
    return count



# ---- CI Manifest comparison ----------------------------------------------
# A CI manifest is a JSON file produced by the build pipeline listing
# expected asset URLs and their SHA-256 hashes. Unlike the baseline store
# (which trusts the first scan), a manifest is produced from a known-good
# build and can detect compromise even on the very first scan.
#
# Manifest schema:
#   {
#     "version": 1,
#     "build_id": "<ci_build_id>",
#     "created_at": <unix_ts>,
#     "assets": {
#       "<asset_url_pattern>": "<sha256_hex>",
#       ...
#     }
#   }
#
# Asset URL patterns support:
#   - Exact match: "https://example.com/app.js"
#   - Suffix match: "*/app.js"  (matches any asset URL ending in /app.js)
#   - Contains match: "*chunk*"  (matches any URL containing "chunk")


@dataclass(slots=True)
class ManifestDrift:
    """Drift report comparing live assets against a CI-produced manifest."""
    mismatched: list[tuple[str, str, str]]  # (asset_url, expected_hash, actual_hash)
    unexpected: list[tuple[str, str]]       # (asset_url, actual_hash) — not in manifest
    missing: list[str]                      # manifest entries with no matching asset

    def has_drift(self) -> bool:
        return bool(self.mismatched or self.unexpected)


class ManifestStore:
    """Loads and queries a CI-produced asset manifest."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.build_id: str = ""
        self.created_at: int = 0
        self._assets: dict[str, str] = {}  # pattern -> sha256

    def load(self) -> bool:
        if not self.path.exists():
            return False
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return False
        if not isinstance(data, dict) or data.get("version") != 1:
            return False
        self.build_id = str(data.get("build_id", ""))
        self.created_at = int(data.get("created_at", 0))
        assets = data.get("assets")
        if not isinstance(assets, dict):
            return False
        self._assets = {k: v for k, v in assets.items() if isinstance(v, str)}
        return True

    def _match_pattern(self, pattern: str, url: str) -> bool:
        """Check if a URL matches a manifest pattern."""
        if pattern == url:
            return True
        if pattern.startswith("*/"):
            return url.endswith(pattern[1:])
        if pattern.startswith("*") and pattern.endswith("*"):
            return pattern[1:-1] in url
        if pattern.startswith("*"):
            return url.endswith(pattern[1:])
        if pattern.endswith("*"):
            return url.startswith(pattern[:-1])
        return False

    def find_expected_hash(self, url: str) -> str | None:
        """Return the expected SHA-256 for a URL, or None if not in manifest."""
        # Exact match first
        if url in self._assets:
            return self._assets[url]
        # Pattern matching
        for pattern, expected_hash in self._assets.items():
            if "*" in pattern and self._match_pattern(pattern, url):
                return expected_hash
        return None

    @property
    def patterns(self) -> set[str]:
        return set(self._assets.keys())

    def __len__(self) -> int:
        return len(self._assets)


def compare_manifest(
    target: str,
    assets: dict[str, Any],
    manifest: ManifestStore,
) -> ManifestDrift:
    """Compare live assets against a CI-produced manifest.

    Unlike compare_target() (which diffs against the last observed state),
    this diffs against a known-good build output. It catches compromise
    even on the very first scan.
    """
    current_hashes: dict[str, str] = {}
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(asset_url, str) or not isinstance(content, str):
            continue
        if not _is_hashable(asset_url):
            continue
        current_hashes[asset_url] = _sha256_of(content)

    mismatched: list[tuple[str, str, str]] = []
    unexpected: list[tuple[str, str]] = []
    matched_patterns: set[str] = set()

    for url, actual_hash in current_hashes.items():
        expected = manifest.find_expected_hash(url)
        if expected is None:
            unexpected.append((url, actual_hash))
        else:
            # Track which manifest entries were matched
            for pattern in manifest.patterns:
                if manifest._match_pattern(pattern, url):
                    matched_patterns.add(pattern)
            if expected != actual_hash:
                mismatched.append((url, expected, actual_hash))

    # Manifest entries that had no matching live asset
    missing = sorted(manifest.patterns - matched_patterns)

    return ManifestDrift(
        mismatched=mismatched,
        unexpected=unexpected,
        missing=missing,
    )


def apply_manifest_findings(
    target: str,
    drift: ManifestDrift,
    bucket: FindingBucket,
    manifest: ManifestStore,
) -> None:
    """Emit findings from manifest comparison."""
    for asset_url, expected, actual in drift.mismatched:
        bucket.add(Finding(
            module="integrity.manifest",
            severity=Severity.CRITICAL,
            title=f"Asset hash mismatch vs CI manifest: {asset_url.rsplit('/', 1)[-1]}",
            target=asset_url,
            detail=(
                f"Live asset hash does not match the CI-produced manifest "
                f"(build_id={manifest.build_id}). "
                f"Expected sha256={expected[:16]}… got sha256={actual[:16]}… "
                "This indicates the deployed bundle differs from the build output — "
                "either a CDN injection, supply-chain compromise, or unauthorized deploy."
            ),
            evidence=f"expected={expected} actual={actual}",
            remediation=(
                "IMMEDIATE: Take the deployment offline. Compare the live bundle "
                "byte-for-byte against your CI artifact. Check CDN configuration, "
                "deploy credentials, and CI pipeline integrity. If the mismatch "
                "is unexplained, assume compromise — rotate all secrets, audit "
                "recent transactions, and notify users."
            ),
        ))

    # Only flag unexpected assets if there are also mismatches or if the
    # count is suspiciously high (a few extra assets from analytics/etc is normal)
    if drift.mismatched or len(drift.unexpected) > 5:
        for asset_url, actual_hash in drift.unexpected[:10]:
            bucket.add(Finding(
                module="integrity.manifest",
                severity=Severity.HIGH,
                title=f"Asset not in CI manifest: {asset_url.rsplit('/', 1)[-1]}",
                target=asset_url,
                detail=(
                    f"Asset is served in production but has no corresponding entry "
                    f"in the CI manifest (build_id={manifest.build_id}). "
                    "This could be a legitimate third-party script (analytics, CDN) "
                    "or an injected payload."
                ),
                evidence=f"sha256={actual_hash}",
                remediation=(
                    "Verify this asset is expected. If it's a third-party script, "
                    "add it to the manifest with its expected hash. If unexpected, "
                    "investigate its origin."
                ),
            ))
