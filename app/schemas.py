"""Request and response models for the HTTP API."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.crypto import load_public_key


class Role(StrEnum):
    ADMIN = "admin"
    SERVICE = "service"
    AGENT = "agent"
    WORKLOAD = "workload"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IdentityCreate(_Strict):
    name: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9][a-z0-9._-]+$")
    role: Role
    public_key: str = Field(description="Base64 raw 32-byte Ed25519 public key")

    @field_validator("public_key")
    @classmethod
    def _valid_key(cls, value: str) -> str:
        try:
            load_public_key(value)
        except ValueError as exc:
            raise ValueError("public_key must be a base64-encoded raw Ed25519 public key") from exc
        return value


class IdentityOut(BaseModel):
    id: str
    name: str
    role: Role
    revoked: bool
    created_at: float
    revoked_at: float | None = None


class ChallengeRequest(_Strict):
    identity_id: str = Field(min_length=1, max_length=64)


class ChallengeResponse(BaseModel):
    nonce: str
    expires_at: float
    sign: str = Field(description="Sign UTF-8 bytes of: nhi-sentinel/v1/token-request|<identity_id>|<nonce>")


class TokenRequest(_Strict):
    identity_id: str = Field(min_length=1, max_length=64)
    nonce: str = Field(min_length=16, max_length=128)
    signature: str = Field(min_length=1, max_length=256, description="Base64 Ed25519 signature")


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth token type, not a secret
    expires_in: int
    expires_at: float


class WhoAmI(BaseModel):
    identity_id: str
    name: str
    role: Role
    token_expires_at: float


class RevokeResponse(BaseModel):
    identity_id: str
    revoked: bool
    tokens_revoked: int


class ReviewDecisionValue(StrEnum):
    APPROVE = "approve"
    REMEDIATE = "remediate"
    ACCEPT_RISK = "accept_risk"


REVIEW_STATUS = {
    ReviewDecisionValue.APPROVE: "approved",
    ReviewDecisionValue.REMEDIATE: "remediation_required",
    ReviewDecisionValue.ACCEPT_RISK: "risk_accepted",
}


class ReviewDecision(_Strict):
    decision: ReviewDecisionValue
    note: str = Field(min_length=3, max_length=2000)
