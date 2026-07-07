"""Finding model and severity aggregation."""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any, Iterable


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        return cls[value.upper()]


@dataclass(slots=True)
class Finding:
    module: str
    severity: Severity
    title: str
    target: str
    detail: str
    evidence: str | None = None
    remediation: str | None = None
    references: tuple[str, ...] = field(default_factory=tuple)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        d["references"] = list(self.references)
        return d


class FindingBucket:
    def __init__(self) -> None:
        self._items: list[Finding] = []

    def add(self, finding: Finding) -> None:
        self._items.append(finding)

    def extend(self, items: Iterable[Finding]) -> None:
        self._items.extend(items)

    def by_severity(self) -> dict[Severity, list[Finding]]:
        out: dict[Severity, list[Finding]] = {s: [] for s in Severity}
        for f in self._items:
            out[f.severity].append(f)
        return out

    def sorted(self) -> list[Finding]:
        return sorted(
            self._items,
            key=lambda f: (-int(f.severity), f.module, f.target, f.title),
        )

    @property
    def items(self) -> list[Finding]:
        return self._items

    def __len__(self) -> int:
        return len(self._items)

    def summary(self) -> dict[str, int]:
        counts = {s.name: 0 for s in Severity}
        for f in self._items:
            counts[f.severity.name] += 1
        counts["TOTAL"] = len(self._items)
        return counts
