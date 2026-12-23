"""Typed domain models used by FACET."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    evidence_id: str
    case_id: str
    source: str
    artifact_type: str
    observable_type: str
    observable_value: str
    normalized_observable: str
    observed_at_utc: datetime
    sha256: str
    confidence: float
    artifact_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["observed_at_utc"] = self.observed_at_utc.isoformat().replace("+00:00", "Z")
        result.pop("normalized_observable", None)
        return result


@dataclass(frozen=True, slots=True)
class CorrelationEdge:
    source_evidence_id: str
    target_evidence_id: str
    case_id: str
    observable_type: str
    normalized_observable: str
    correlation_score: float
    score_method: str = "geometric_mean_of_source_confidence_values"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
