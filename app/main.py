"""FastAPI application: zero-trust NHI authentication plus the governance API."""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status

from app import __version__
from app.config import Settings
from app.crypto import handshake_message, hash_token, new_nonce, new_token, verify_signature
from app.db import ChallengeState, Database, Identity
from app.ratelimit import RateLimiter
from app.schemas import (
    REVIEW_STATUS,
    ChallengeRequest,
    ChallengeResponse,
    IdentityCreate,
    IdentityOut,
    ReviewDecision,
    RevokeResponse,
    Role,
    TokenRequest,
    TokenResponse,
    WhoAmI,
)
from app.security import UNAUTHORIZED, Principal, current_principal, get_db, now, require_admin, throttle
from engine import InventoryBatch, assess_batch


def _identity_out(identity: Identity) -> IdentityOut:
    return IdentityOut(
        id=identity.id,
        name=identity.name,
        role=Role(identity.role),
        revoked=identity.revoked,
        created_at=identity.created_at,
        revoked_at=identity.revoked_at,
    )


def create_app(settings: Settings | None = None, clock: Callable[[], float] = time.time) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        app.state.db.close()

    app = FastAPI(
        title="nhi-sentinel-core",
        version=__version__,
        description="Zero-trust runtime enforcement and evidence-based risk governance for non-human identities.",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.clock = clock
    app.state.limiter = RateLimiter(settings.auth_rate_limit_per_minute)
    app.state.db = Database(settings.db_path)

    if settings.bootstrap_admin_name and settings.bootstrap_admin_public_key:
        db: Database = app.state.db
        if db.get_identity_by_name(settings.bootstrap_admin_name) is None:
            IdentityCreate(
                name=settings.bootstrap_admin_name, role=Role.ADMIN, public_key=settings.bootstrap_admin_public_key
            )  # validates the key
            admin = db.create_identity(
                settings.bootstrap_admin_name, Role.ADMIN.value, settings.bootstrap_admin_public_key, clock()
            )
            db.audit(clock(), "identity.bootstrap", "success", subject=admin.id, detail={"name": admin.name})

    # ---------------------------------------------------------------- health
    @app.get("/healthz", tags=["meta"])
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    # ---------------------------------------------------------------- auth
    @app.post("/v1/auth/challenge", response_model=ChallengeResponse, tags=["auth"])
    def issue_challenge(body: ChallengeRequest, request: Request) -> ChallengeResponse:
        throttle(request, "challenge")
        db, ts = get_db(request), now(request)
        identity = db.get_identity(body.identity_id)
        if identity is None or identity.revoked:
            reason = "unknown_identity" if identity is None else "identity_revoked"
            db.audit(ts, "auth.challenge", "denied", subject=body.identity_id, detail={"reason": reason})
            raise UNAUTHORIZED
        # Keep expired rows for one more lifetime so a late exchange is still reported as expired.
        db.purge_expired_challenges(ts - settings.challenge_ttl_seconds)
        nonce = new_nonce()
        expires_at = ts + settings.challenge_ttl_seconds
        db.create_challenge(nonce, identity.id, expires_at)
        db.audit(ts, "auth.challenge", "issued", actor=identity.id)
        return ChallengeResponse(
            nonce=nonce, expires_at=expires_at, sign=f"nhi-sentinel/v1/token-request|{identity.id}|{nonce}"
        )

    @app.post("/v1/auth/token", response_model=TokenResponse, tags=["auth"])
    def exchange_token(body: TokenRequest, request: Request) -> TokenResponse:
        throttle(request, "token")
        db, ts = get_db(request), now(request)

        def deny(reason: str) -> HTTPException:
            db.audit(ts, "auth.token", "denied", actor=body.identity_id, detail={"reason": reason})
            return UNAUTHORIZED

        identity = db.get_identity(body.identity_id)
        if identity is None:
            raise deny("unknown_identity")
        if identity.revoked:
            raise deny("identity_revoked")
        # The nonce is burned before the signature is checked, so every nonce
        # gets exactly one attempt, whether that attempt is valid or forged.
        state = db.consume_challenge(body.nonce, identity.id, ts)
        if state != ChallengeState.OK:
            raise deny(state)
        if not verify_signature(identity.public_key, handshake_message(identity.id, body.nonce), body.signature):
            raise deny("bad_signature")
        token = new_token()
        expires_at = ts + settings.token_ttl_seconds
        db.store_token(hash_token(token), identity.id, ts, expires_at)
        db.audit(ts, "auth.token", "issued", actor=identity.id, detail={"expires_at": expires_at})
        return TokenResponse(access_token=token, expires_in=settings.token_ttl_seconds, expires_at=expires_at)

    @app.post("/v1/auth/revoke", tags=["auth"])
    def revoke_own_token(request: Request, principal: Principal = Depends(current_principal)) -> dict[str, bool]:
        db = get_db(request)
        revoked = db.revoke_token(principal.token_hash)
        db.audit(now(request), "auth.token_revoke", "success", actor=principal.identity.id)
        return {"revoked": revoked}

    @app.get("/v1/whoami", response_model=WhoAmI, tags=["protected"])
    def whoami(principal: Principal = Depends(current_principal)) -> WhoAmI:
        return WhoAmI(
            identity_id=principal.identity.id,
            name=principal.identity.name,
            role=Role(principal.identity.role),
            token_expires_at=principal.token_expires_at,
        )

    # ---------------------------------------------------------------- admin
    @app.post("/v1/admin/identities", response_model=IdentityOut, status_code=status.HTTP_201_CREATED, tags=["admin"])
    def register_identity(
        body: IdentityCreate, request: Request, admin: Principal = Depends(require_admin)
    ) -> IdentityOut:
        db, ts = get_db(request), now(request)
        if db.get_identity_by_name(body.name) is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="identity name already exists")
        identity = db.create_identity(body.name, body.role.value, body.public_key, ts)
        db.audit(
            ts,
            "identity.create",
            "success",
            actor=admin.identity.id,
            subject=identity.id,
            detail={"name": identity.name, "role": identity.role},
        )
        return _identity_out(identity)

    @app.get("/v1/admin/identities", response_model=list[IdentityOut], tags=["admin"])
    def list_identities(request: Request, _: Principal = Depends(require_admin)) -> list[IdentityOut]:
        return [_identity_out(i) for i in get_db(request).list_identities()]

    @app.post("/v1/admin/identities/{identity_id}/revoke", response_model=RevokeResponse, tags=["admin"])
    def revoke_identity(
        identity_id: str, request: Request, admin: Principal = Depends(require_admin)
    ) -> RevokeResponse:
        db, ts = get_db(request), now(request)
        identity = db.get_identity(identity_id)
        if identity is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="identity not found")
        revoked_tokens = db.revoke_identity(identity_id, ts)
        if revoked_tokens is None:
            db.audit(
                ts,
                "identity.revoke",
                "denied",
                actor=admin.identity.id,
                subject=identity_id,
                detail={"reason": "last_active_admin"},
            )
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="cannot revoke the last active admin")
        db.audit(
            ts,
            "identity.revoke",
            "success",
            actor=admin.identity.id,
            subject=identity_id,
            detail={"tokens_revoked": revoked_tokens},
        )
        return RevokeResponse(identity_id=identity_id, revoked=True, tokens_revoked=revoked_tokens)

    @app.get("/v1/admin/audit", tags=["admin"])
    def audit_log(
        request: Request,
        limit: int = Query(100, ge=1, le=1000),
        event: str | None = None,
        _: Principal = Depends(require_admin),
    ) -> list[dict[str, Any]]:
        return get_db(request).audit_events(limit=limit, event=event)

    # ---------------------------------------------------------------- governance
    @app.post("/v1/governance/inventory", status_code=status.HTTP_201_CREATED, tags=["governance"])
    def ingest_inventory(
        batch: InventoryBatch, request: Request, admin: Principal = Depends(require_admin)
    ) -> dict[str, Any]:
        db, ts = get_db(request), now(request)
        batch_id = f"batch_{uuid.uuid4().hex[:12]}"
        records = {r.id: r for r in batch.identities}
        if len(records) != len(batch.identities):
            raise HTTPException(status_code=422, detail="duplicate identity ids in batch")
        assessments = assess_batch(batch, batch_id=batch_id)
        opened = db.save_batch(
            batch_id=batch_id,
            source=batch.source,
            collector=batch.collector,
            collected_at=batch.collected_at.isoformat(),
            ingested_at=ts,
            ingested_by=admin.identity.id,
            payload_sha256=assessments[0].provenance.payload_sha256 if assessments[0].provenance else "",
            assessments=[
                (
                    a.nhi_id,
                    a.score,
                    records[a.nhi_id].model_dump_json(),
                    a.model_dump_json(),
                    a.review_reason if a.requires_review else None,
                )
                for a in assessments
            ],
        )
        db.audit(
            ts,
            "governance.ingest",
            "success",
            actor=admin.identity.id,
            subject=batch_id,
            detail={"source": batch.source, "records": len(assessments), "reviews_opened": len(opened)},
        )
        return {
            "batch_id": batch_id,
            "records": len(assessments),
            "reviews_opened": len(opened),
            "high_risk": sum(1 for a in assessments if a.score >= 50),
            "provenance": db.get_batch(batch_id),
        }

    @app.get("/v1/governance/findings", tags=["governance"])
    def findings(
        request: Request, min_score: int = Query(0, ge=0, le=100), _: Principal = Depends(require_admin)
    ) -> list[dict[str, Any]]:
        return get_db(request).list_assessments(min_score=min_score)

    @app.get("/v1/governance/findings/{nhi_id}", tags=["governance"])
    def finding(nhi_id: str, request: Request, _: Principal = Depends(require_admin)) -> dict[str, Any]:
        result = get_db(request).get_assessment(nhi_id)
        if result is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no assessment for that NHI")
        return result

    @app.get("/v1/governance/reviews", tags=["governance"])
    def reviews(
        request: Request, status_filter: str | None = Query(None, alias="status"), _: Principal = Depends(require_admin)
    ) -> list[dict[str, Any]]:
        return get_db(request).list_reviews(status=status_filter)

    @app.post("/v1/governance/reviews/{review_id}/decision", tags=["governance"])
    def decide(
        review_id: int, body: ReviewDecision, request: Request, admin: Principal = Depends(require_admin)
    ) -> dict[str, Any]:
        db, ts = get_db(request), now(request)
        existing = db.get_review(review_id)
        if existing is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="review not found")
        new_status = REVIEW_STATUS[body.decision]
        if not db.decide_review(review_id, new_status, admin.identity.name, body.note, ts):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="review already decided")
        db.audit(
            ts,
            "governance.review",
            new_status,
            actor=admin.identity.id,
            subject=existing["nhi_id"],
            detail={"review_id": review_id, "note": body.note},
        )
        review = db.get_review(review_id)
        if review is None:  # pragma: no cover - updated above
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="review not found")
        return review

    return app
