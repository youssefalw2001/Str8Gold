"""Optional external rug-fingerprint registry.

Users can pass a JSON file via --registry. Schema:

    {
      "version": 1,
      "generated_at": "2026-Q3",
      "families": [
        {
          "family": "InfernoDrainerToken",
          "notes": "Token bytecode used by Inferno drainer clones",
          "selector_fingerprint": "<sha256 of sorted-joined 4-byte selectors>",
          "min_selectors": 12,
          "must_have_selectors": ["40c10f19", "f2fde38b"],
          "must_not_have_selectors": ["715018a6"],
          "severity": "CRITICAL"
        },
        ...
      ]
    }

The registry is *additive*: whatever the user supplies, omen uses.
There is no shipped registry of curated bytecode families here — omen
computes fingerprints from live-scanned contracts and lets you build
your own database over time. Ship-with-defaults would be misleading
if the fingerprints aren't verified against real known-bad tokens.
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger("omen.registry")


@dataclass
class RugFamily:
    family: str
    notes: str
    selector_fingerprint: str
    min_selectors: int = 0
    must_have_selectors: list[str] = field(default_factory=list)
    must_not_have_selectors: list[str] = field(default_factory=list)
    severity: str = "HIGH"


@dataclass
class Registry:
    families: list[RugFamily] = field(default_factory=list)
    version: int = 0
    source: str = ""


def selector_fingerprint(selectors: list[str]) -> str:
    """SHA-256 of the sorted-joined selector list. Order-independent."""
    canon = ",".join(sorted(set(s.lower() for s in selectors)))
    return hashlib.sha256(canon.encode()).hexdigest()


def load(path: str | Path) -> Registry:
    p = Path(path)
    if not p.exists():
        log.warning("registry path %s does not exist — using empty registry", p)
        return Registry(source=str(p))
    try:
        data = json.loads(p.read_text())
    except Exception as e:
        log.error("failed to parse registry %s: %s", p, e)
        return Registry(source=str(p))
    reg = Registry(version=data.get("version", 0), source=str(p))
    for entry in data.get("families") or []:
        reg.families.append(RugFamily(
            family=entry.get("family", "unknown"),
            notes=entry.get("notes", ""),
            selector_fingerprint=entry.get("selector_fingerprint", "").lower(),
            min_selectors=entry.get("min_selectors", 0),
            must_have_selectors=[
                s.lower() for s in entry.get("must_have_selectors", [])
            ],
            must_not_have_selectors=[
                s.lower() for s in entry.get("must_not_have_selectors", [])
            ],
            severity=entry.get("severity", "HIGH"),
        ))
    log.info("loaded %d families from %s", len(reg.families), p)
    return reg


def match(reg: Registry, selectors: list[str]) -> list[RugFamily]:
    """Return every family in the registry whose fingerprint or heuristic
    signals match this selector list."""
    hits: list[RugFamily] = []
    sels = set(s.lower() for s in selectors)
    fp = selector_fingerprint(list(sels))
    for fam in reg.families:
        if fam.selector_fingerprint and fam.selector_fingerprint == fp:
            hits.append(fam)
            continue
        # Heuristic fallback: must-have all AND must-not-have none AND
        # count >= min_selectors.
        if fam.must_have_selectors:
            if not set(fam.must_have_selectors).issubset(sels):
                continue
        if fam.must_not_have_selectors:
            if set(fam.must_not_have_selectors) & sels:
                continue
        if len(sels) < fam.min_selectors:
            continue
        # Only take heuristic hits if we had at least ONE constraint —
        # avoid matching everything when a family entry is under-specified.
        if fam.must_have_selectors or fam.must_not_have_selectors or fam.min_selectors:
            hits.append(fam)
    return hits
