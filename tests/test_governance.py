"""Inventory ingestion, findings and reviewer workflow over HTTP."""

from __future__ import annotations

from typing import Any

from tests.conftest import Harness

EXPECTED_REVIEWS = {"nhi-001", "nhi-002", "nhi-005", "nhi-006", "nhi-008", "nhi-012"}


def ingest(harness: Harness, fixture_data: dict[str, Any]) -> dict[str, Any]:
    r = harness.client.post("/v1/governance/inventory", json=fixture_data["batch"], headers=harness.admin_headers())
    assert r.status_code == 201, r.text
    body: dict[str, Any] = r.json()
    return body


def test_ingest_records_provenance(harness: Harness, fixture_data: dict[str, Any]) -> None:
    body = ingest(harness, fixture_data)
    assert body["records"] == 12
    assert body["high_risk"] == 5
    prov = body["provenance"]
    assert prov["source"] == "synthetic-cloud-iam"
    assert prov["ingested_by"] == harness.admin.identity_id
    assert len(prov["payload_sha256"]) == 64


def test_findings_sorted_and_filterable(harness: Harness, fixture_data: dict[str, Any]) -> None:
    ingest(harness, fixture_data)
    all_findings = harness.client.get("/v1/governance/findings", headers=harness.admin_headers()).json()
    scores = [f["score"] for f in all_findings]
    assert scores == sorted(scores, reverse=True) and len(scores) == 12
    high = harness.client.get("/v1/governance/findings?min_score=50", headers=harness.admin_headers()).json()
    assert {f["nhi_id"] for f in high} == {"nhi-001", "nhi-002", "nhi-005", "nhi-006", "nhi-012"}


def test_single_finding_is_explainable(harness: Harness, fixture_data: dict[str, Any]) -> None:
    ingest(harness, fixture_data)
    f = harness.client.get("/v1/governance/findings/nhi-006", headers=harness.admin_headers()).json()
    assert f["score"] == 66
    assert f["confidence"] == 0.15
    assert {v["rule_id"] for v in f["violations"]} == {"R2", "R5"}
    assert f["provenance"]["batch_id"].startswith("batch_")
    assert harness.client.get("/v1/governance/findings/nope", headers=harness.admin_headers()).status_code == 404


def test_reviews_opened_for_risky_identities(harness: Harness, fixture_data: dict[str, Any]) -> None:
    body = ingest(harness, fixture_data)
    assert body["reviews_opened"] == len(EXPECTED_REVIEWS)
    pending = harness.client.get("/v1/governance/reviews?status=pending", headers=harness.admin_headers()).json()
    assert {r["nhi_id"] for r in pending} == EXPECTED_REVIEWS


def test_reingest_does_not_duplicate_pending_reviews(harness: Harness, fixture_data: dict[str, Any]) -> None:
    ingest(harness, fixture_data)
    second = ingest(harness, fixture_data)
    assert second["reviews_opened"] == 0
    pending = harness.client.get("/v1/governance/reviews?status=pending", headers=harness.admin_headers()).json()
    assert len(pending) == len(EXPECTED_REVIEWS)


def test_review_decision_workflow(harness: Harness, fixture_data: dict[str, Any]) -> None:
    ingest(harness, fixture_data)
    pending = harness.client.get("/v1/governance/reviews?status=pending", headers=harness.admin_headers()).json()
    review = next(r for r in pending if r["nhi_id"] == "nhi-002")

    r = harness.client.post(
        f"/v1/governance/reviews/{review['id']}/decision",
        json={"decision": "remediate", "note": "rotate and scope down"},
        headers=harness.admin_headers(),
    )
    assert r.status_code == 200
    assert r.json()["status"] == "remediation_required"
    assert r.json()["reviewer"] == "root-admin"

    again = harness.client.post(
        f"/v1/governance/reviews/{review['id']}/decision",
        json={"decision": "approve", "note": "changed my mind"},
        headers=harness.admin_headers(),
    )
    assert again.status_code == 409

    missing = harness.client.post(
        "/v1/governance/reviews/99999/decision",
        json={"decision": "approve", "note": "n/a"},
        headers=harness.admin_headers(),
    )
    assert missing.status_code == 404

    audited = harness.client.get("/v1/admin/audit?event=governance.review", headers=harness.admin_headers()).json()
    assert audited[0]["subject"] == "nhi-002"


def test_invalid_inventory_rejected(harness: Harness, fixture_data: dict[str, Any]) -> None:
    bad = {**fixture_data["batch"], "identities": []}
    assert harness.client.post("/v1/governance/inventory", json=bad, headers=harness.admin_headers()).status_code == 422
    naive = {**fixture_data["batch"], "collected_at": "2026-12-01T00:00:00"}
    assert (
        harness.client.post("/v1/governance/inventory", json=naive, headers=harness.admin_headers()).status_code == 422
    )


def test_duplicate_ids_in_batch_rejected(harness: Harness, fixture_data: dict[str, Any]) -> None:
    ids = fixture_data["batch"]["identities"]
    dup = {**fixture_data["batch"], "identities": [ids[0], ids[0]]}
    assert harness.client.post("/v1/governance/inventory", json=dup, headers=harness.admin_headers()).status_code == 422
