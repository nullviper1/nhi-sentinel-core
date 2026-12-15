"""Explainable 0-100 weighted risk score.

Six factors, weights summing to 100. Each factor reports the points it added,
whether those points came from observed evidence, and a plain-language reason.

Missing telemetry is never treated as safe. An unknown factor scores
UNKNOWN_PENALTY of its weight: worse than a typical good observation and
short of the worst case. It is recorded in `unknown_fields` and lowers `confidence`.
"""

from __future__ import annotations

from datetime import datetime

from engine.models import CredentialType, Environment, Factor, FactorStatus, NHIRecord

WEIGHTS: dict[str, float] = {
    "privilege": 25.0,
    "rotation": 20.0,
    "dormancy": 15.0,
    "ownership": 15.0,
    "exposure": 15.0,
    "credential_type": 10.0,
}
UNKNOWN_PENALTY = 0.6
ROTATION_OVERDUE_DAYS = 90
DORMANT_DAYS = 90


class PrivilegeLevel:
    NONE = "none"
    READ = "read"
    WRITE = "write"
    ADMIN = "admin"


_WRITE_MARKERS = ("write", "delete", "manage", "deploy", "create", "update")


def privilege_level(scopes: list[str]) -> str:
    level = PrivilegeLevel.NONE
    for raw in scopes:
        scope = raw.strip().lower()
        if not scope:
            continue
        if scope in {"*", "admin", "root", "owner"} or scope.endswith((":*", ":admin", ":owner")):
            return PrivilegeLevel.ADMIN
        if any(marker in scope for marker in _WRITE_MARKERS):
            level = PrivilegeLevel.WRITE
        elif level == PrivilegeLevel.NONE:
            level = PrivilegeLevel.READ
    return level


def days_between(earlier: datetime, later: datetime) -> float:
    return (later - earlier).total_seconds() / 86400.0


def _unknown(name: str, what: str) -> Factor:
    weight = WEIGHTS[name]
    return Factor(
        name=name,
        weight=weight,
        points=round(weight * UNKNOWN_PENALTY, 2),
        status=FactorStatus.UNKNOWN,
        evidence=f"{what} not reported; scored at {int(UNKNOWN_PENALTY * 100)}% of weight instead of assuming safe",
    )


def _observed(name: str, fraction: float, evidence: str, status: FactorStatus = FactorStatus.OBSERVED) -> Factor:
    weight = WEIGHTS[name]
    return Factor(name=name, weight=weight, points=round(weight * fraction, 2), status=status, evidence=evidence)


def score_privilege(rec: NHIRecord) -> Factor:
    if rec.scopes is None:
        return _unknown("privilege", "scopes")
    level = privilege_level(rec.scopes)
    fraction = {
        PrivilegeLevel.ADMIN: 1.0,
        PrivilegeLevel.WRITE: 0.5,
        PrivilegeLevel.READ: 0.1,
        PrivilegeLevel.NONE: 0.0,
    }[level]
    return _observed("privilege", fraction, f"{level} privilege from scopes {sorted(rec.scopes)}")


def rotation_age_days(rec: NHIRecord, as_of: datetime) -> float | None:
    reference = rec.last_rotated_at or rec.created_at
    return None if reference is None else days_between(reference, as_of)


def score_rotation(rec: NHIRecord, as_of: datetime) -> Factor:
    if rec.credential_type in (CredentialType.SHORT_LIVED, CredentialType.FEDERATED):
        return _observed(
            "rotation",
            0.0,
            f"{rec.credential_type.value} credentials rotate automatically",
            FactorStatus.NOT_APPLICABLE,
        )
    age = rotation_age_days(rec, as_of)
    if age is None:
        return _unknown("rotation", "last rotation and creation time")
    if age > 365:
        fraction = 1.0
    elif age > 180:
        fraction = 0.8
    elif age > ROTATION_OVERDUE_DAYS:
        fraction = 0.6
    elif age > 30:
        fraction = 0.25
    else:
        fraction = 0.0
    basis = "rotation" if rec.last_rotated_at else "creation (never rotated)"
    return _observed("rotation", fraction, f"{age:.0f} days since {basis}")


def dormant_days(rec: NHIRecord, as_of: datetime) -> float | None:
    return None if rec.last_used_at is None else days_between(rec.last_used_at, as_of)


def score_dormancy(rec: NHIRecord, as_of: datetime) -> Factor:
    if rec.disabled:
        return _observed("dormancy", 0.0, "identity is disabled", FactorStatus.NOT_APPLICABLE)
    idle = dormant_days(rec, as_of)
    if idle is None:
        return _unknown("dormancy", "last-used time")
    fraction = 1.0 if idle > DORMANT_DAYS else 0.5 if idle > 30 else 0.0
    return _observed("dormancy", fraction, f"last used {idle:.0f} days before collection")


def score_ownership(rec: NHIRecord) -> Factor:
    if rec.owner is None or not rec.owner.strip():
        # A missing owner is itself the finding: nobody is accountable.
        return _observed("ownership", 1.0, "no accountable owner recorded")
    return _observed("ownership", 0.0, f"owned by {rec.owner}")


def score_exposure(rec: NHIRecord) -> Factor:
    if rec.environment is None:
        return _unknown("exposure", "environment")
    fraction = {Environment.PRODUCTION: 1.0, Environment.STAGING: 0.5, Environment.DEVELOPMENT: 0.15}[rec.environment]
    return _observed("exposure", fraction, f"runs in {rec.environment.value}")


def score_credential_type(rec: NHIRecord) -> Factor:
    if rec.credential_type is None:
        return _unknown("credential_type", "credential type")
    fraction = {CredentialType.STATIC: 1.0, CredentialType.SHORT_LIVED: 0.2, CredentialType.FEDERATED: 0.0}[
        rec.credential_type
    ]
    return _observed("credential_type", fraction, f"{rec.credential_type.value} credential")


def score_factors(rec: NHIRecord, as_of: datetime) -> list[Factor]:
    return [
        score_privilege(rec),
        score_rotation(rec, as_of),
        score_dormancy(rec, as_of),
        score_ownership(rec),
        score_exposure(rec),
        score_credential_type(rec),
    ]


def total_score(factors: list[Factor]) -> int:
    raw = sum(f.points for f in factors)
    return max(0, min(100, int(raw + 0.5)))  # round half up, deterministic


def confidence(factors: list[Factor]) -> float:
    unknown_weight = sum(f.weight for f in factors if f.status == FactorStatus.UNKNOWN)
    return round(1.0 - unknown_weight / 100.0, 2)
