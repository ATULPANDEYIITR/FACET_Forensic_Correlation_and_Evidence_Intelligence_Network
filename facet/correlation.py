"""Deterministic, case-scoped evidence correlation."""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .errors import InputValidationError
from .models import CorrelationEdge, EvidenceRecord
from .validation import MAX_EDGES, MAX_GROUP_SIZE


def correlate(records: list[EvidenceRecord], min_score: float = 0.0) -> list[CorrelationEdge]:
    """Link evidence only when records in the same case share a normalized observable.

    The score is a ranking heuristic (geometric mean of source confidence values),
    not a probability, attribution, or statement that two artifacts share an author.
    """
    if not math.isfinite(min_score) or not 0.0 <= min_score <= 1.0:
        raise InputValidationError("min_score must be a finite number between 0 and 1 inclusive")
    groups: dict[tuple[str, str, str], list[EvidenceRecord]] = defaultdict(list)
    seen_evidence_ids: set[str] = set()
    for record in records:
        if not record.evidence_id or record.evidence_id in seen_evidence_ids:
            raise InputValidationError(f"duplicate or empty evidence_id '{record.evidence_id}'")
        seen_evidence_ids.add(record.evidence_id)
        if not math.isfinite(record.confidence) or not 0.0 <= record.confidence <= 1.0:
            raise InputValidationError(
                f"evidence '{record.evidence_id}' confidence must be a finite number between 0 and 1 inclusive"
            )
        groups[(record.case_id, record.observable_type, record.normalized_observable)].append(record)

    edges: list[CorrelationEdge] = []
    for (case_id, observable_type, observable), group in sorted(groups.items()):
        ordered = sorted(group, key=lambda item: item.evidence_id)
        if len(ordered) > MAX_GROUP_SIZE:
            raise InputValidationError(
                f"correlation group for case '{case_id}' and observable '{observable_type}' "
                f"exceeds the {MAX_GROUP_SIZE} record safety limit"
            )
        for left_index, left in enumerate(ordered):
            for right in ordered[left_index + 1:]:
                score = math.sqrt(left.confidence * right.confidence)
                if score < min_score:
                    continue
                edges.append(CorrelationEdge(
                    source_evidence_id=left.evidence_id,
                    target_evidence_id=right.evidence_id,
                    case_id=case_id,
                    observable_type=observable_type,
                    normalized_observable=observable,
                    correlation_score=round(score, 6),
                ))
                if len(edges) > MAX_EDGES:
                    raise InputValidationError(f"correlation output exceeds the {MAX_EDGES} edge safety limit")
    return sorted(edges, key=lambda edge: (
        edge.case_id, edge.source_evidence_id, edge.target_evidence_id,
        edge.observable_type, edge.normalized_observable,
    ))


def build_report(
    records: list[EvidenceRecord],
    edges: list[CorrelationEdge],
    artifact_verification: dict[str, str] | None = None,
    *,
    min_score: float = 0.0,
    input_inventory_sha256: str | None = None,
) -> dict[str, Any]:
    """Build a portable JSON evidence graph report with reproducibility metadata."""
    verification = artifact_verification or {}
    evidence_ids = {record.evidence_id for record in records}
    verified_ids = {evidence_id for evidence_id in evidence_ids if verification.get(evidence_id) == "verified"}
    return {
        "schema_version": "1.2",
        "analysis": {
            "engine": "FACET",
            "engine_version": __version__,
            "correlation_method": "exact_normalized_observable_within_case",
            "score_method": "geometric_mean_of_source_confidence_values",
            "normalization_method": "typed_conservative_case_sensitive_v2",
            "minimum_score": min_score,
            "input_inventory_sha256": input_inventory_sha256,
        },
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "disclaimer": (
            "Correlations are investigative leads based on matching normalized observables. "
            "They do not establish identity, intent, causation, authenticity, or guilt. "
            "Preserve original artifacts and obtain independent validation before conclusions."
        ),
        "summary": {
            "case_count": len({record.case_id for record in records}),
            "evidence_count": len(records),
            "correlation_count": len(edges),
            "verified_artifact_count": len(verified_ids),
        },
        "evidence": [
            {**record.to_dict(), "artifact_verification": verification.get(record.evidence_id, "not_requested")}
            for record in sorted(records, key=lambda item: item.evidence_id)
        ],
        "correlations": [edge.to_dict() for edge in edges],
    }
