"""Inventory and assessment data models.

Telemetry fields are optional on purpose: real NHI inventories are incomplete,
and the engine has to tell "observed to be fine" apart from "never observed".
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class NHIKind(StrEnum):
    API_KEY = "api_key"
    SERVICE_ACCOUNT = "service_account"
    AI_AGENT = "ai_agent"
    WORKLOAD_TOKEN = "workload_token"  # noqa: S105  # nosec B105


class Environment(StrEnum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"


class CredentialType(StrEnum):
    STATIC = "static"
    SHORT_LIVED = "short_lived"
    FEDERATED = "federated"


class NHIRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=256)
    kind: NHIKind
    owner: str | None = None
    environment: Environment | None = None
    scopes: list[str] | None = None
    credential_type: CredentialType | None = None
    created_at: AwareDatetime | None = None
    last_rotated_at: AwareDatetime | None = None
    last_used_at: AwareDatetime | None = None
    disabled: bool = False


class InventoryBatch(BaseModel):
    """One export from one source system. `collected_at` is the evidence time."""

    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1, max_length=128)
    collector: str = Field(min_length=1, max_length=128)
    collected_at: AwareDatetime
    identities: list[NHIRecord] = Field(min_length=1, max_length=10_000)


class Provenance(BaseModel):
    batch_id: str
    source: str
    collector: str
    collected_at: AwareDatetime
    payload_sha256: str


class FactorStatus(StrEnum):
    OBSERVED = "observed"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class Factor(BaseModel):
    name: str
    weight: float
    points: float
    status: FactorStatus
    evidence: str


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Violation(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    evidence: str


class Assessment(BaseModel):
    nhi_id: str
    name: str
    kind: NHIKind
    score: int = Field(ge=0, le=100)
    band: Severity
    confidence: float = Field(ge=0.0, le=1.0, description="Share of score weight backed by observed evidence")
    unknown_fields: list[str]
    factors: list[Factor]
    violations: list[Violation]
    requires_review: bool
    review_reason: str | None
    provenance: Provenance | None = None
