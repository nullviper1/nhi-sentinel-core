"""Handshake, replay, expiry-boundary and revocation tests."""

from __future__ import annotations

from app.client import generate_keypair
from tests.conftest import CHALLENGE_TTL, TOKEN_TTL, Harness


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ------------------------------------------------------------------ positive path
def test_full_handshake_then_protected_call(harness: Harness) -> None:
    agent = harness.register("billing-agent", "agent")
    token = harness.login(agent)
    r = harness.client.get("/v1/whoami", headers=bearer(token))
    assert r.status_code == 200
    body = r.json()
    assert body["identity_id"] == agent.identity_id
    assert body["role"] == "agent"
    assert body["token_expires_at"] == harness.clock.now + TOKEN_TTL


def test_token_response_shape(harness: Harness) -> None:
    agent = harness.register("shape-agent")
    nonce = harness.challenge(agent.identity_id)["nonce"]
    body = harness.exchange(agent, nonce).json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == TOKEN_TTL
    assert len(body["access_token"]) >= 43


def test_raw_tokens_are_never_stored(harness: Harness, db_path: str) -> None:
    agent = harness.register("hash-agent")
    token = harness.login(agent)
    with open(db_path, "rb") as fh:
        assert token.encode() not in fh.read()


# ------------------------------------------------------------------ replay protection
def test_replayed_nonce_is_rejected(harness: Harness) -> None:
    agent = harness.register("replay-agent")
    nonce = harness.challenge(agent.identity_id)["nonce"]
    first = harness.exchange(agent, nonce)
    assert first.status_code == 200
    replay = harness.exchange(agent, nonce)
    assert replay.status_code == 401
    assert "nonce_replayed" in harness.audit_reasons("auth.token")


def test_captured_request_cannot_be_replayed_verbatim(harness: Harness) -> None:
    agent = harness.register("capture-agent")
    nonce = harness.challenge(agent.identity_id)["nonce"]
    from app.client import sign_challenge

    payload = {
        "identity_id": agent.identity_id,
        "nonce": nonce,
        "signature": sign_challenge(agent.key, agent.identity_id, nonce),
    }
    assert harness.client.post("/v1/auth/token", json=payload).status_code == 200
    assert harness.client.post("/v1/auth/token", json=payload).status_code == 401


def test_failed_attempt_burns_the_nonce(harness: Harness) -> None:
    agent = harness.register("burn-agent")
    attacker_key, _ = generate_keypair()
    nonce = harness.challenge(agent.identity_id)["nonce"]
    assert harness.exchange(agent, nonce, signer=attacker_key).status_code == 401
    assert harness.exchange(agent, nonce).status_code == 401  # even the real key can't reuse it
    reasons = harness.audit_reasons("auth.token")
    assert "bad_signature" in reasons and "nonce_replayed" in reasons


def test_nonce_issued_to_another_identity_is_rejected(harness: Harness) -> None:
    alice = harness.register("alice-svc", "service")
    mallory = harness.register("mallory-svc", "service")
    alice_nonce = harness.challenge(alice.identity_id)["nonce"]
    assert harness.exchange(mallory, alice_nonce).status_code == 401
    assert "nonce_identity_mismatch" in harness.audit_reasons("auth.token")


def test_unknown_nonce_rejected(harness: Harness) -> None:
    agent = harness.register("unknown-nonce-agent")
    assert harness.exchange(agent, "x" * 43).status_code == 401
    assert "unknown_nonce" in harness.audit_reasons("auth.token")


def test_signature_for_other_identity_rejected(harness: Harness) -> None:
    agent = harness.register("binding-agent")
    nonce = harness.challenge(agent.identity_id)["nonce"]
    r = harness.exchange(agent, nonce, identity_id="nhi_someoneelse")
    assert r.status_code == 401
    assert "bad_signature" in harness.audit_reasons("auth.token")


def test_unknown_identity_cannot_get_challenge(harness: Harness) -> None:
    r = harness.client.post("/v1/auth/challenge", json={"identity_id": "nhi_doesnotexist"})
    assert r.status_code == 401
    assert r.json()["detail"] == "authentication failed"  # no account enumeration detail


# ------------------------------------------------------------------ expiry boundaries
def test_challenge_valid_just_before_expiry(harness: Harness) -> None:
    agent = harness.register("chal-edge-ok")
    nonce = harness.challenge(agent.identity_id)["nonce"]
    harness.clock.advance(CHALLENGE_TTL - 0.001)
    assert harness.exchange(agent, nonce).status_code == 200


def test_challenge_rejected_exactly_at_expiry(harness: Harness) -> None:
    agent = harness.register("chal-edge-exp")
    nonce = harness.challenge(agent.identity_id)["nonce"]
    harness.clock.advance(CHALLENGE_TTL)
    assert harness.exchange(agent, nonce).status_code == 401
    assert "nonce_expired" in harness.audit_reasons("auth.token")


def test_token_valid_just_before_expiry(harness: Harness) -> None:
    agent = harness.register("tok-edge-ok")
    token = harness.login(agent)
    harness.clock.advance(TOKEN_TTL - 0.001)
    assert harness.client.get("/v1/whoami", headers=bearer(token)).status_code == 200


def test_token_rejected_exactly_at_expiry(harness: Harness) -> None:
    agent = harness.register("tok-edge-exp")
    token = harness.login(agent)
    harness.clock.advance(TOKEN_TTL)
    assert harness.client.get("/v1/whoami", headers=bearer(token)).status_code == 401
    assert "token_expired" in harness.audit_reasons("access")


def test_token_rejected_long_after_expiry(harness: Harness) -> None:
    agent = harness.register("tok-late")
    token = harness.login(agent)
    harness.clock.advance(TOKEN_TTL * 100)
    assert harness.client.get("/v1/whoami", headers=bearer(token)).status_code == 401


# ------------------------------------------------------------------ revocation
def test_identity_revocation_is_immediate(harness: Harness) -> None:
    agent = harness.register("revoke-agent")
    token = harness.login(agent)
    assert harness.client.get("/v1/whoami", headers=bearer(token)).status_code == 200

    r = harness.client.post(f"/v1/admin/identities/{agent.identity_id}/revoke", headers=harness.admin_headers())
    assert r.status_code == 200
    assert r.json() == {"identity_id": agent.identity_id, "revoked": True, "tokens_revoked": 1}

    # Same clock instant: no grace period, no cache.
    assert harness.client.get("/v1/whoami", headers=bearer(token)).status_code == 401
    assert "token_revoked" in harness.audit_reasons("access")


def test_revoked_identity_cannot_reauthenticate(harness: Harness) -> None:
    agent = harness.register("revoked-reauth")
    pending_nonce = harness.challenge(agent.identity_id)["nonce"]
    harness.client.post(f"/v1/admin/identities/{agent.identity_id}/revoke", headers=harness.admin_headers())
    assert harness.client.post("/v1/auth/challenge", json={"identity_id": agent.identity_id}).status_code == 401
    assert harness.exchange(agent, pending_nonce).status_code == 401  # outstanding challenge is dead too


def test_revocation_kills_all_tokens_of_identity(harness: Harness) -> None:
    agent = harness.register("multi-token")
    tokens = [harness.login(agent) for _ in range(3)]
    r = harness.client.post(f"/v1/admin/identities/{agent.identity_id}/revoke", headers=harness.admin_headers())
    assert r.json()["tokens_revoked"] == 3
    assert all(harness.client.get("/v1/whoami", headers=bearer(t)).status_code == 401 for t in tokens)


def test_revocation_does_not_affect_other_identities(harness: Harness) -> None:
    a = harness.register("keep-agent")
    b = harness.register("drop-agent")
    ta, tb = harness.login(a), harness.login(b)
    harness.client.post(f"/v1/admin/identities/{b.identity_id}/revoke", headers=harness.admin_headers())
    assert harness.client.get("/v1/whoami", headers=bearer(ta)).status_code == 200
    assert harness.client.get("/v1/whoami", headers=bearer(tb)).status_code == 401


def test_self_revoke_token(harness: Harness) -> None:
    agent = harness.register("self-revoke")
    token = harness.login(agent)
    assert harness.client.post("/v1/auth/revoke", headers=bearer(token)).json() == {"revoked": True}
    assert harness.client.get("/v1/whoami", headers=bearer(token)).status_code == 401


# ------------------------------------------------------------------ malformed credentials
def test_missing_and_garbage_tokens_rejected(harness: Harness) -> None:
    assert harness.client.get("/v1/whoami").status_code == 401
    assert harness.client.get("/v1/whoami", headers=bearer("garbage")).status_code == 401
    assert harness.client.get("/v1/whoami", headers={"Authorization": "Basic Zm9vOmJhcg=="}).status_code == 401
    reasons = harness.audit_reasons("access")
    assert "missing_token" in reasons and "unknown_token" in reasons


def test_token_request_rejects_extra_fields(harness: Harness) -> None:
    agent = harness.register("strict-agent")
    r = harness.client.post(
        "/v1/auth/token",
        json={"identity_id": agent.identity_id, "nonce": "x" * 43, "signature": "AA==", "role": "admin"},
    )
    assert r.status_code == 422
