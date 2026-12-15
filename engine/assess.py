"""Combine scoring and policy into one assessment per identity."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from typing import Any

from engine.models import Assessment, InventoryBatch, NHIRecord, Provenance, Severity
from engine.policy import evaluate_rules
from engine.scoring import confidence, score_factors, total_score

HIGH_RISK_THRESHOLD = 50


def band_for(score: int) -> Severity:
    if score >= 75:
        return Severity.CRITICAL
    if score >= HIGH_RISK_THRESHOLD:
        return Severity.HIGH
    if score >= 25:
        return Severity.MEDIUM
    return Severity.LOW


def assess(rec: NHIRecord, as_of: datetime, provenance: Provenance | None = None) -> Assessment:
    factors = score_factors(rec, as_of)
    violations = evaluate_rules(rec, as_of, factors)
    score = total_score(factors)
    band = band_for(score)

    reasons: list[str] = []
    if band in (Severity.CRITICAL, Severity.HIGH):
        reasons.append(f"risk score {score} ({band.value})")
    for v in violations:
        if v.severity in (Severity.CRITICAL, Severity.HIGH) or v.rule_id == "R5":
            reasons.append(f"{v.rule_id}: {v.title}")

    return Assessment(
        nhi_id=rec.id,
        name=rec.name,
        kind=rec.kind,
        score=score,
        band=band,
        confidence=confidence(factors),
        unknown_fields=[f.name for f in factors if f.status.value == "unknown"],
        factors=factors,
        violations=violations,
        requires_review=bool(reasons),
        review_reason="; ".join(reasons) or None,
        provenance=provenance,
    )


def payload_digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def assess_batch(batch: InventoryBatch, batch_id: str | None = None) -> list[Assessment]:
    """Assess every identity in a batch, measuring ages against the evidence time."""
    provenance = Provenance(
        batch_id=batch_id or f"batch_{uuid.uuid4().hex[:12]}",
        source=batch.source,
        collector=batch.collector,
        collected_at=batch.collected_at,
        payload_sha256=payload_digest(batch.model_dump(mode="json")),
    )
    return [assess(rec, batch.collected_at, provenance) for rec in batch.identities]
