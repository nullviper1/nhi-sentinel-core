from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.client import generate_keypair
from app.config import Settings
from app.main import create_app
from tests.conftest import FakeClock, Harness

ADMIN_ROUTES = [
    ("get", "/v1/admin/identities"),
    ("get", "/v1/admin/audit"),
    ("post", "/v1/admin/identities/nhi_x/revoke"),
    ("get", "/v1/governance/findings"),
    ("get", "/v1/governance/reviews"),
]


@pytest.mark.parametrize("role", ["agent", "service", "workload"])
@pytest.mark.parametrize(("method", "path"), ADMIN_ROUTES)
def test_non_admin_roles_are_forbidden(harness: Harness, role: str, method: str, path: str) -> None:
    actor = harness.register(f"{role}-{method}-{abs(hash(path)) % 10_000}", role)
    token = harness.login(actor)
    r = getattr(harness.client, method)(path, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_non_admin_cannot_register_identities(harness: Harness) -> None:
    agent = harness.register("escalation-agent")
    token = harness.login(agent)
    _, pub = generate_keypair()
    r = harness.client.post(
        "/v1/admin/identities",
        json={"name": "evil-admin", "role": "admin", "public_key": pub},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 403
    assert "insufficient_role" in harness.audit_reasons("access")


def test_unauthenticated_admin_calls_are_401(harness: Harness) -> None:
    for method, path in ADMIN_ROUTES:
        assert getattr(harness.client, method)(path).status_code == 401


def test_duplicate_identity_name_conflicts(harness: Harness) -> None:
    harness.register("dup-agent")
    _, pub = generate_keypair()
    r = harness.client.post(
        "/v1/admin/identities",
        json={"name": "dup-agent", "role": "agent", "public_key": pub},
        headers=harness.admin_headers(),
    )
    assert r.status_code == 409


@pytest.mark.parametrize("public_key", ["", "not-a-key", "QUFBQQ=="])
def test_invalid_public_key_rejected(harness: Harness, public_key: str) -> None:
    r = harness.client.post(
        "/v1/admin/identities",
        json={"name": "bad-key-agent", "role": "agent", "public_key": public_key},
        headers=harness.admin_headers(),
    )
    assert r.status_code == 422


def test_revoke_unknown_identity_404(harness: Harness) -> None:
    r = harness.client.post("/v1/admin/identities/nhi_missing/revoke", headers=harness.admin_headers())
    assert r.status_code == 404


def test_admin_actions_are_audited(harness: Harness) -> None:
    agent = harness.register("audited-agent")
    harness.client.post(f"/v1/admin/identities/{agent.identity_id}/revoke", headers=harness.admin_headers())
    events = harness.client.get("/v1/admin/audit?limit=500", headers=harness.admin_headers()).json()
    kinds = {(e["event"], e["outcome"]) for e in events}
    assert ("identity.create", "success") in kinds
    assert ("identity.revoke", "success") in kinds
    assert ("auth.token", "issued") in kinds
    revoke = next(e for e in events if e["event"] == "identity.revoke")
    assert revoke["actor"] == harness.admin.identity_id and revoke["subject"] == agent.identity_id


def test_audit_log_persists_across_restarts(db_path: str) -> None:
    _key, pub = generate_keypair()
    settings = Settings(db_path=db_path, bootstrap_admin_name="root-admin", bootstrap_admin_public_key=pub)
    first = create_app(settings, clock=FakeClock())
    first.state.db.audit(1.0, "test.marker", "success", detail={"n": 1})
    with TestClient(first):
        pass
    second = create_app(settings, clock=FakeClock())
    events = second.state.db.audit_events(event="test.marker")
    assert len(events) == 1 and events[0]["detail"] == {"n": 1}
    # The bootstrap admin isn't duplicated on restart.
    assert len([i for i in second.state.db.list_identities() if i.name == "root-admin"]) == 1
    second.state.db.close()
