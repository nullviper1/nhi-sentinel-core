"""Risk scoring and policy rules, checked against the 12 synthetic fixtures."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from engine import InventoryBatch, NHIRecord, assess, assess_batch
from engine.models import FactorStatus, Severity
from engine.scoring import UNKNOWN_PENALTY, WEIGHTS, PrivilegeLevel, privilege_level

AS_OF = datetime(2026, 12, 1, tzinfo=UTC)

# Hand-computed from the documented weights; any scoring change must update these.
EXPECTED_SCORES = {
    "nhi-001": 58,
    "nhi-002": 85,
    "nhi-003": 20,
    "nhi-004": 28,
    "nhi-005": 78,
    "nhi-006": 66,
    "nhi-007": 20,
    "nhi-008": 40,
    "nhi-009": 46,
    "nhi-010": 48,
    "nhi-011": 20,
    "nhi-012": 59,
}


@pytest.fixture(scope="module")
def batch(fixture_data: dict[str, Any]) -> InventoryBatch:
    return InventoryBatch.model_validate(fixture_data["batch"])


def test_fixture_set_has_twelve_records(batch: InventoryBatch, fixture_data: dict[str, Any]) -> None:
    assert len(batch.identities) == 12
    assert set(fixture_data["ground_truth"]) == {r.id for r in batch.identities}


@pytest.mark.parametrize("nhi_id", sorted(EXPECTED_SCORES))
def test_fixture_scores(batch: InventoryBatch, nhi_id: str) -> None:
    rec = next(r for r in batch.identities if r.id == nhi_id)
    assert assess(rec, batch.collected_at).score == EXPECTED_SCORES[nhi_id]


@pytest.mark.parametrize("nhi_id", sorted(EXPECTED_SCORES))
def test_fixture_rules_match_ground_truth(batch: InventoryBatch, fixture_data: dict[str, Any], nhi_id: str) -> None:
    rec = next(r for r in batch.identities if r.id == nhi_id)
    fired = sorted(v.rule_id for v in assess(rec, batch.collected_at).violations)
    assert fired == sorted(fixture_data["ground_truth"][nhi_id]["rules"])


def test_scores_are_deterministic(batch: InventoryBatch) -> None:
    first = [a.model_dump(exclude={"provenance"}) for a in assess_batch(batch)]
    second = [a.model_dump(exclude={"provenance"}) for a in assess_batch(batch)]
    assert first == second


def test_factor_points_add_up_and_weights_sum_to_100(batch: InventoryBatch) -> None:
    assert sum(WEIGHTS.values()) == 100
    for a in assess_batch(batch):
        assert abs(sum(f.points for f in a.factors) - a.score) <= 0.5
        assert all(f.evidence for f in a.factors)


# ------------------------------------------------------------------ unknown telemetry
def _rec(**kw: Any) -> NHIRecord:
    base: dict[str, Any] = {"id": "x", "name": "x", "kind": "api_key", "owner": "team"}
    base.update(kw)
    return NHIRecord.model_validate(base)


def test_missing_telemetry_scores_worse_than_observed_safe() -> None:
    safe = _rec(
        environment="development",
        scopes=[],
        credential_type="federated",
        created_at="2026-11-30T00:00:00Z",
        last_used_at="2026-11-30T00:00:00Z",
    )
    unknown = _rec()
    a_safe, a_unknown = assess(safe, AS_OF), assess(unknown, AS_OF)
    assert a_unknown.score > a_safe.score
    assert a_unknown.confidence < a_safe.confidence == 1.0
    assert set(a_unknown.unknown_fields) == {"privilege", "rotation", "dormancy", "exposure", "credential_type"}


def test_unknown_factor_scores_at_documented_penalty() -> None:
    a = assess(_rec(), AS_OF)
    for f in a.factors:
        if f.status == FactorStatus.UNKNOWN:
            assert f.points == round(f.weight * UNKNOWN_PENALTY, 2)
            assert "not reported" in f.evidence


def test_fully_unknown_record_is_high_risk_and_flagged() -> None:
    a = assess(_rec(owner=None), AS_OF)
    assert a.band in (Severity.HIGH, Severity.CRITICAL)
    assert {v.rule_id for v in a.violations} == {"R2", "R5"}
    assert a.requires_review


def test_one_unknown_field_does_not_trigger_r5() -> None:
    a = assess(
        _rec(environment="production", scopes=["read"], credential_type="static", created_at="2026-11-01T00:00:00Z"),
        AS_OF,
    )
    assert a.unknown_fields == ["dormancy"]
    assert "R5" not in {v.rule_id for v in a.violations}


# ------------------------------------------------------------------ boundaries and helpers
@pytest.mark.parametrize(("days", "fires"), [(90, False), (91, True)])
def test_r3_rotation_boundary(days: int, fires: bool) -> None:
    rotated = datetime.fromtimestamp(AS_OF.timestamp() - days * 86400, tz=UTC)
    a = assess(_rec(credential_type="static", last_rotated_at=rotated.isoformat()), AS_OF)
    assert ("R3" in {v.rule_id for v in a.violations}) is fires


@pytest.mark.parametrize(("days", "fires"), [(90, False), (91, True)])
def test_r4_dormancy_boundary(days: int, fires: bool) -> None:
    used = datetime.fromtimestamp(AS_OF.timestamp() - days * 86400, tz=UTC)
    a = assess(_rec(last_used_at=used.isoformat()), AS_OF)
    assert ("R4" in {v.rule_id for v in a.violations}) is fires


def test_disabled_identity_skips_dormancy_rules() -> None:
    a = assess(
        _rec(
            credential_type="static",
            created_at="2020-01-01T00:00:00Z",
            last_used_at="2020-01-01T00:00:00Z",
            disabled=True,
        ),
        AS_OF,
    )
    assert not {"R3", "R4"} & {v.rule_id for v in a.violations}


@pytest.mark.parametrize(
    ("scopes", "level"),
    [
        (["*"], PrivilegeLevel.ADMIN),
        (["storage:admin"], PrivilegeLevel.ADMIN),
        (["repo:*"], PrivilegeLevel.ADMIN),
        (["repo:write", "kb:read"], PrivilegeLevel.WRITE),
        (["deploy:create"], PrivilegeLevel.WRITE),
        (["kb:read"], PrivilegeLevel.READ),
        ([], PrivilegeLevel.NONE),
    ],
)
def test_privilege_classification(scopes: list[str], level: str) -> None:
    assert privilege_level(scopes) == level


def test_naive_datetimes_rejected() -> None:
    with pytest.raises(ValidationError):
        _rec(created_at="2026-01-01T00:00:00")


def test_unknown_fields_in_records_rejected() -> None:
    with pytest.raises(ValidationError):
        _rec(password="hunter2")


def test_provenance_attached_to_every_assessment(batch: InventoryBatch) -> None:
    results = assess_batch(batch, batch_id="batch_test")
    digests = {a.provenance.payload_sha256 for a in results if a.provenance}
    assert len(digests) == 1 and len(next(iter(digests))) == 64
    assert all(a.provenance and a.provenance.source == "synthetic-cloud-iam" for a in results)
