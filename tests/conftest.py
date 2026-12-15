from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.client import generate_keypair, sign_challenge
from app.config import Settings
from app.main import create_app

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "nhi_fixtures.json"
T0 = 1_800_000_000.0
TOKEN_TTL = 300
CHALLENGE_TTL = 60


class FakeClock:
    def __init__(self, start: float = T0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class Actor:
    identity_id: str
    key: Ed25519PrivateKey
    public_key: str


class Harness:
    def __init__(self, client: TestClient, clock: FakeClock, admin: Actor) -> None:
        self.client = client
        self.clock = clock
        self.admin = admin
        self._admin_token: str | None = None

    def challenge(self, identity_id: str) -> dict[str, Any]:
        r = self.client.post("/v1/auth/challenge", json={"identity_id": identity_id})
        assert r.status_code == 200, r.text
        return r.json()

    def exchange(
        self, actor: Actor, nonce: str, signer: Ed25519PrivateKey | None = None, identity_id: str | None = None
    ) -> Any:
        ident = identity_id or actor.identity_id
        sig = sign_challenge(signer or actor.key, ident, nonce)
        return self.client.post(
            "/v1/auth/token", json={"identity_id": actor.identity_id, "nonce": nonce, "signature": sig}
        )

    def login(self, actor: Actor) -> str:
        nonce = self.challenge(actor.identity_id)["nonce"]
        r = self.exchange(actor, nonce)
        assert r.status_code == 200, r.text
        token: str = r.json()["access_token"]
        return token

    def admin_headers(self) -> dict[str, str]:
        if self._admin_token is None:
            self._admin_token = self.login(self.admin)
        return {"Authorization": f"Bearer {self._admin_token}"}

    def register(self, name: str, role: str = "agent") -> Actor:
        key, pub = generate_keypair()
        r = self.client.post(
            "/v1/admin/identities", json={"name": name, "role": role, "public_key": pub}, headers=self.admin_headers()
        )
        assert r.status_code == 201, r.text
        return Actor(identity_id=r.json()["id"], key=key, public_key=pub)

    def audit_reasons(self, event: str) -> list[str]:
        db = self.client.app.state.db  # type: ignore[attr-defined]
        return [e["detail"].get("reason") for e in db.audit_events(limit=1000, event=event)]


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def db_path(tmp_path: Path) -> str:
    return str(tmp_path / "test.db")


@pytest.fixture
def harness(db_path: str, clock: FakeClock) -> Iterator[Harness]:
    key, pub = generate_keypair()
    settings = Settings(
        db_path=db_path,
        token_ttl_seconds=TOKEN_TTL,
        challenge_ttl_seconds=CHALLENGE_TTL,
        bootstrap_admin_name="root-admin",
        bootstrap_admin_public_key=pub,
    )
    app = create_app(settings, clock=clock)
    admin_identity = app.state.db.get_identity_by_name("root-admin")
    assert admin_identity is not None
    with TestClient(app) as client:
        yield Harness(client, clock, Actor(admin_identity.id, key, pub))


@pytest.fixture(scope="session")
def fixture_data() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(FIXTURES.read_text(encoding="utf-8"))
    return data
