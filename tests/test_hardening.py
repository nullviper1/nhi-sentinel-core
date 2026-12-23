"""Regression tests for stale approvals, unbounded growth and admin lockout."""

from __future__ import annotations

import copy
import sqlite3
from typing import Any

from app.db import MAX_CHALLENGES_PER_IDENTITY
from tests.conftest import CHALLENGE_TTL, Harness

REVIEWS = "/v1/governance/reviews?status=pending"


def _rows(db_path: str, table: str) -> int:
    with sqlite3.connect(db_path) as conn:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])  # noqa: S608


def test_changed_evidence_supersedes_pending_review(harness: Harness, fixture_data: dict[str, Any]) -> None:
    batch = copy.deepcopy(fixture_data["batch"])
    record = {k: v for k, v in batch["identities"][1].items() if k != "ground_truth"}
    batch["identities"] = [record]
    headers = harness.admin_headers()
    harness.client.post("/v1/governance/inventory", json=batch, headers=headers)
    [old] = harness.client.get(REVIEWS, headers=headers).json()

    record["name"] = "renamed-after-review-opened"
    harness.client.post("/v1/governance/inventory", json=batch, headers=headers)
    [new] = harness.client.get(REVIEWS, headers=headers).json()

    assert new["id"] != old["id"]
    stale = harness.client.post(
        f"/v1/governance/reviews/{old['id']}/decision",
        json={"decision": "approve", "note": "old view"},
        headers=headers,
    )
    assert stale.status_code == 409


def test_challenges_are_capped_and_purged(harness: Harness, db_path: str) -> None:
    agent = harness.register("flood-agent")
    harness.admin_headers()
    for _ in range(MAX_CHALLENGES_PER_IDENTITY + 10):
        harness.clock.advance(0.6)
        harness.challenge(agent.identity_id)
    assert _rows(db_path, "challenges") <= MAX_CHALLENGES_PER_IDENTITY + 1
    harness.clock.advance(CHALLENGE_TTL * 3)
    harness.challenge(agent.identity_id)
    assert _rows(db_path, "challenges") == 1


def test_unauthenticated_requests_are_throttled_without_writes(harness: Harness, db_path: str) -> None:
    limit = harness.client.app.state.limiter.limit  # type: ignore[attr-defined]
    for _ in range(limit):
        assert harness.client.get("/v1/whoami").status_code == 401
    before = _rows(db_path, "audit_log")
    assert harness.client.get("/v1/whoami").status_code == 429
    assert _rows(db_path, "audit_log") == before
    harness.clock.advance(61)
    assert harness.client.get("/v1/whoami").status_code == 401


def test_last_admin_cannot_be_revoked(harness: Harness) -> None:
    headers = harness.admin_headers()
    url = f"/v1/admin/identities/{harness.admin.identity_id}/revoke"
    assert harness.client.post(url, headers=headers).status_code == 409
    assert harness.client.get("/v1/whoami", headers=headers).status_code == 200
    harness.register("second-admin", role="admin")
    assert harness.client.post(url, headers=headers).status_code == 200
