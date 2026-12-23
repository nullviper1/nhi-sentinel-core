"""SQLite persistence: identities, challenges, tokens, audit log and governance state.

All SQL is parameterized. A single connection is shared behind a lock, which
keeps check-and-set operations (nonce consumption, revocation) atomic.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    role         TEXT NOT NULL,
    public_key   TEXT NOT NULL,
    revoked      INTEGER NOT NULL DEFAULT 0,
    created_at   REAL NOT NULL,
    revoked_at   REAL
);
CREATE TABLE IF NOT EXISTS challenges (
    nonce        TEXT PRIMARY KEY,
    identity_id  TEXT NOT NULL REFERENCES identities(id),
    expires_at   REAL NOT NULL,
    used         INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tokens (
    token_hash   TEXT PRIMARY KEY,
    identity_id  TEXT NOT NULL REFERENCES identities(id),
    issued_at    REAL NOT NULL,
    expires_at   REAL NOT NULL,
    revoked      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    event        TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    actor        TEXT,
    subject      TEXT,
    detail       TEXT
);
CREATE TABLE IF NOT EXISTS inventory_batches (
    batch_id       TEXT PRIMARY KEY,
    source         TEXT NOT NULL,
    collector      TEXT NOT NULL,
    collected_at   TEXT NOT NULL,
    ingested_at    REAL NOT NULL,
    ingested_by    TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    record_count   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS nhi_assessments (
    nhi_id         TEXT PRIMARY KEY,
    batch_id       TEXT NOT NULL REFERENCES inventory_batches(batch_id),
    score          INTEGER NOT NULL,
    record_json    TEXT NOT NULL,
    assessment_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    nhi_id       TEXT NOT NULL,
    batch_id     TEXT NOT NULL,
    status       TEXT NOT NULL,
    reason       TEXT NOT NULL,
    reviewer     TEXT,
    note         TEXT,
    created_at   REAL NOT NULL,
    decided_at   REAL
);
CREATE INDEX IF NOT EXISTS idx_tokens_identity ON tokens(identity_id);
CREATE INDEX IF NOT EXISTS idx_reviews_status ON reviews(status);
"""


# Outstanding challenges kept per identity; the oldest are dropped first.
MAX_CHALLENGES_PER_IDENTITY = 100


@dataclass(frozen=True)
class Identity:
    id: str
    name: str
    role: str
    public_key: str
    revoked: bool
    created_at: float
    revoked_at: float | None


@dataclass(frozen=True)
class TokenRecord:
    identity: Identity
    issued_at: float
    expires_at: float
    revoked: bool


class ChallengeState:
    OK = "ok"
    UNKNOWN = "unknown_nonce"
    WRONG_IDENTITY = "nonce_identity_mismatch"
    USED = "nonce_replayed"
    EXPIRED = "nonce_expired"


def _identity(row: sqlite3.Row) -> Identity:
    return Identity(
        id=row["id"],
        name=row["name"],
        role=row["role"],
        public_key=row["public_key"],
        revoked=bool(row["revoked"]),
        created_at=row["created_at"],
        revoked_at=row["revoked_at"],
    )


class Database:
    def __init__(self, path: str) -> None:
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        # WAL keeps commits durable against process crashes without an fsync per write.
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # identities ---------------------------------------------------------
    def create_identity(self, name: str, role: str, public_key: str, now: float) -> Identity:
        identity_id = f"nhi_{uuid.uuid4().hex[:16]}"
        with self._lock:
            self._conn.execute(
                "INSERT INTO identities (id, name, role, public_key, created_at) VALUES (?, ?, ?, ?, ?)",
                (identity_id, name, role, public_key, now),
            )
        identity = self.get_identity(identity_id)
        if identity is None:  # pragma: no cover - just inserted
            raise RuntimeError("identity vanished after insert")
        return identity

    def get_identity(self, identity_id: str) -> Identity | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM identities WHERE id = ?", (identity_id,)).fetchone()
        return _identity(row) if row else None

    def get_identity_by_name(self, name: str) -> Identity | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM identities WHERE name = ?", (name,)).fetchone()
        return _identity(row) if row else None

    def list_identities(self) -> list[Identity]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM identities ORDER BY created_at").fetchall()
        return [_identity(r) for r in rows]

    def revoke_identity(self, identity_id: str, now: float) -> int | None:
        """Revoke the identity and every token it holds, in one transaction.

        Returns the number of live tokens that were revoked, or None if the
        identity is the only active admin and must not be revoked.
        """
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                others = self._conn.execute(
                    "SELECT COUNT(*) FROM identities WHERE role = 'admin' AND revoked = 0 AND id != ?",
                    (identity_id,),
                ).fetchone()[0]
                target = self._conn.execute(
                    "SELECT role, revoked FROM identities WHERE id = ?", (identity_id,)
                ).fetchone()
                if target and target["role"] == "admin" and not target["revoked"] and not others:
                    self._conn.execute("ROLLBACK")
                    return None
                self._conn.execute(
                    "UPDATE identities SET revoked = 1, revoked_at = ? WHERE id = ? AND revoked = 0",
                    (now, identity_id),
                )
                cur = self._conn.execute(
                    "UPDATE tokens SET revoked = 1 WHERE identity_id = ? AND revoked = 0",
                    (identity_id,),
                )
                self._conn.execute(
                    "UPDATE challenges SET used = 1 WHERE identity_id = ? AND used = 0",
                    (identity_id,),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return cur.rowcount

    # challenges ---------------------------------------------------------
    def create_challenge(self, nonce: str, identity_id: str, expires_at: float) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO challenges (nonce, identity_id, expires_at) VALUES (?, ?, ?)",
                (nonce, identity_id, expires_at),
            )
            self._conn.execute(
                "DELETE FROM challenges WHERE identity_id = ? AND nonce NOT IN "
                "(SELECT nonce FROM challenges WHERE identity_id = ? ORDER BY rowid DESC LIMIT ?)",
                (identity_id, identity_id, MAX_CHALLENGES_PER_IDENTITY),
            )

    def consume_challenge(self, nonce: str, identity_id: str, now: float) -> str:
        """Atomically burn a nonce. Every nonce can succeed at most once."""
        with self._lock:
            row = self._conn.execute(
                "SELECT identity_id, expires_at, used FROM challenges WHERE nonce = ?", (nonce,)
            ).fetchone()
            if row is None:
                return ChallengeState.UNKNOWN
            if row["identity_id"] != identity_id:
                return ChallengeState.WRONG_IDENTITY
            if row["used"]:
                return ChallengeState.USED
            # Burn the nonce whether or not it has expired or the signature checks out.
            self._conn.execute("UPDATE challenges SET used = 1 WHERE nonce = ? AND used = 0", (nonce,))
            if now >= row["expires_at"]:
                return ChallengeState.EXPIRED
            return ChallengeState.OK

    def purge_expired_challenges(self, now: float) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM challenges WHERE expires_at <= ?", (now,))
        return cur.rowcount

    # tokens -------------------------------------------------------------
    def store_token(self, token_hash: str, identity_id: str, issued_at: float, expires_at: float) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO tokens (token_hash, identity_id, issued_at, expires_at) VALUES (?, ?, ?, ?)",
                (token_hash, identity_id, issued_at, expires_at),
            )

    def get_token(self, token_hash: str) -> TokenRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT t.issued_at, t.expires_at, t.revoked AS token_revoked, i.* "
                "FROM tokens t JOIN identities i ON i.id = t.identity_id WHERE t.token_hash = ?",
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        return TokenRecord(
            identity=_identity(row),
            issued_at=row["issued_at"],
            expires_at=row["expires_at"],
            revoked=bool(row["token_revoked"]),
        )

    def revoke_token(self, token_hash: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0", (token_hash,)
            )
        return cur.rowcount == 1

    # audit --------------------------------------------------------------
    def audit(
        self,
        now: float,
        event: str,
        outcome: str,
        actor: str | None = None,
        subject: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_log (ts, event, outcome, actor, subject, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (now, event, outcome, actor, subject, json.dumps(detail or {}, sort_keys=True)),
            )

    def audit_events(self, limit: int = 100, event: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if event:
                rows = self._conn.execute(
                    "SELECT * FROM audit_log WHERE event = ? ORDER BY id DESC LIMIT ?", (event, limit)
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{**dict(r), "detail": json.loads(r["detail"] or "{}")} for r in rows]

    # governance ---------------------------------------------------------
    def save_batch(
        self,
        batch_id: str,
        source: str,
        collector: str,
        collected_at: str,
        ingested_at: float,
        ingested_by: str,
        payload_sha256: str,
        assessments: list[tuple[str, int, str, str, str | None]],
    ) -> list[int]:
        """Store a batch and its assessments; open a pending review where one is needed.

        `assessments` holds (nhi_id, score, record_json, assessment_json, review_reason).
        Returns the ids of reviews opened.
        """
        opened: list[int] = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO inventory_batches (batch_id, source, collector, collected_at, ingested_at, "
                    "ingested_by, payload_sha256, record_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        batch_id,
                        source,
                        collector,
                        collected_at,
                        ingested_at,
                        ingested_by,
                        payload_sha256,
                        len(assessments),
                    ),
                )
                for nhi_id, score, record_json, assessment_json, review_reason in assessments:
                    previous = self._conn.execute(
                        "SELECT score, record_json FROM nhi_assessments WHERE nhi_id = ?", (nhi_id,)
                    ).fetchone()
                    # A pending review only stands while the evidence behind it is unchanged.
                    if previous and (previous["score"], previous["record_json"]) != (score, record_json):
                        self._conn.execute(
                            "UPDATE reviews SET status = 'superseded', note = ?, decided_at = ? "
                            "WHERE nhi_id = ? AND status = 'pending'",
                            (f"superseded by {batch_id}", ingested_at, nhi_id),
                        )
                    self._conn.execute(
                        "INSERT INTO nhi_assessments (nhi_id, batch_id, score, record_json, assessment_json) "
                        "VALUES (?, ?, ?, ?, ?) ON CONFLICT(nhi_id) DO UPDATE SET batch_id = excluded.batch_id, "
                        "score = excluded.score, record_json = excluded.record_json, "
                        "assessment_json = excluded.assessment_json",
                        (nhi_id, batch_id, score, record_json, assessment_json),
                    )
                    if review_reason is None:
                        continue
                    pending = self._conn.execute(
                        "SELECT id FROM reviews WHERE nhi_id = ? AND status = 'pending'", (nhi_id,)
                    ).fetchone()
                    if pending is None:
                        cur = self._conn.execute(
                            "INSERT INTO reviews (nhi_id, batch_id, status, reason, created_at) "
                            "VALUES (?, ?, 'pending', ?, ?)",
                            (nhi_id, batch_id, review_reason, ingested_at),
                        )
                        opened.append(int(cur.lastrowid or 0))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return opened

    def get_batch(self, batch_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM inventory_batches WHERE batch_id = ?", (batch_id,)).fetchone()
        return dict(row) if row else None

    def list_assessments(self, min_score: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT assessment_json FROM nhi_assessments WHERE score >= ? ORDER BY score DESC, nhi_id",
                (min_score,),
            ).fetchall()
        return [json.loads(r["assessment_json"]) for r in rows]

    def get_assessment(self, nhi_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT assessment_json FROM nhi_assessments WHERE nhi_id = ?", (nhi_id,)
            ).fetchone()
        return json.loads(row["assessment_json"]) if row else None

    def list_reviews(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute("SELECT * FROM reviews WHERE status = ? ORDER BY id", (status,)).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM reviews ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def decide_review(self, review_id: int, status: str, reviewer: str, note: str, now: float) -> bool:
        """Close a pending review. Returns False if it doesn't exist or was already decided."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE reviews SET status = ?, reviewer = ?, note = ?, decided_at = ? "
                "WHERE id = ? AND status = 'pending'",
                (status, reviewer, note, now, review_id),
            )
        return cur.rowcount == 1

    def get_review(self, review_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM reviews WHERE id = ?", (review_id,)).fetchone()
        return dict(row) if row else None
