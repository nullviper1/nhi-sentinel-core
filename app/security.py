"""Bearer-token authentication and RBAC dependencies.

Every protected request re-reads token and identity state from the database,
so a revocation takes effect on the very next request, with no cache to expire.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.crypto import hash_token
from app.db import Database, Identity
from app.schemas import Role

_bearer = HTTPBearer(auto_error=False)

UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="authentication failed",
    headers={"WWW-Authenticate": "Bearer"},
)


def throttle(request: Request, bucket: str) -> None:
    """Reject a client that sends too many unauthenticated requests.

    Runs before any database write, so a throttled request adds no rows.
    """
    host = request.client.host if request.client else "unknown"
    if not request.app.state.limiter.allow(f"{bucket}:{host}", now(request)):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="too many requests",
            headers={"Retry-After": "60"},
        )


@dataclass(frozen=True)
class Principal:
    identity: Identity
    token_hash: str
    token_expires_at: float


def get_db(request: Request) -> Database:
    db: Database = request.app.state.db
    return db


def now(request: Request) -> float:
    clock: Callable[[], float] = request.app.state.clock
    return clock()


def current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    db = get_db(request)
    ts = now(request)
    if credentials is None or credentials.scheme.lower() != "bearer":
        throttle(request, "denied")
        db.audit(ts, "access", "denied", detail={"reason": "missing_token", "path": request.url.path})
        raise UNAUTHORIZED
    token_hash = hash_token(credentials.credentials)
    record = db.get_token(token_hash)
    reason: str | None = None
    if record is None:
        reason = "unknown_token"
    elif record.revoked:
        reason = "token_revoked"
    elif record.identity.revoked:
        reason = "identity_revoked"
    elif ts >= record.expires_at:
        reason = "token_expired"
    if reason is not None or record is None:
        throttle(request, "denied")
        db.audit(
            ts,
            "access",
            "denied",
            actor=record.identity.id if record else None,
            detail={"reason": reason, "path": request.url.path},
        )
        raise UNAUTHORIZED
    return Principal(identity=record.identity, token_hash=token_hash, token_expires_at=record.expires_at)


def require_role(*roles: Role) -> Callable[..., Principal]:
    allowed = {r.value for r in roles}

    def _check(request: Request, principal: Principal = Depends(current_principal)) -> Principal:
        if principal.identity.role not in allowed:
            get_db(request).audit(
                now(request),
                "access",
                "forbidden",
                actor=principal.identity.id,
                detail={"reason": "insufficient_role", "role": principal.identity.role, "path": request.url.path},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="insufficient role")
        return principal

    return _check


require_admin = require_role(Role.ADMIN)
