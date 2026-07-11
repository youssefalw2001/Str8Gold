"""Confidence and provenance labels for the GMGN behavioral twin.

A mock behavior must never be presented as production evidence unless it was
actually observed in a redacted production capture.  These labels travel with
all learned contracts and verdicts.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class Confidence(str, Enum):
    OBSERVED_PRODUCTION = "observed_production"
    INFERRED_FRONTEND = "inferred_frontend"
    INFERRED_RESPONSE = "inferred_response"
    HYPOTHETICAL = "hypothetical"
    SYNTHETIC_ONLY = "synthetic_test_only"


@dataclass(frozen=True)
class EvidenceValue:
    value: Any
    confidence: Confidence
    source: str
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "confidence": self.confidence.value,
            "source": self.source,
            "note": self.note,
        }
