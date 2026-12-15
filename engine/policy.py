"""Deterministic governance rules R1-R5.

Rules are independent of the weighted score. A rule fires only on observed
evidence (R5 exists for the case where the evidence is missing).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from engine.models import CredentialType, Environment, Factor, FactorStatus, NHIRecord, Severity, Violation
from engine.scoring import (
    DORMANT_DAYS,
    ROTATION_OVERDUE_DAYS,
    PrivilegeLevel,
    dormant_days,
    privilege_level,
    rotation_age_days,
)

INSUFFICIENT_TELEMETRY_THRESHOLD = 2

Rule = Callable[[NHIRecord, datetime, list[Factor]], Violation | None]


def r1_privileged_static_in_prod(rec: NHIRecord, as_of: datetime, factors: list[Factor]) -> Violation | None:
    if (
        rec.environment == Environment.PRODUCTION
        and rec.credential_type == CredentialType.STATIC
        and rec.scopes is not None
        and privilege_level(rec.scopes) == PrivilegeLevel.ADMIN
    ):
        return Violation(
            rule_id="R1",
            title="Admin-scoped static credential in production",
            severity=Severity.CRITICAL,
            evidence=f"production, static credential, scopes {sorted(rec.scopes)}",
        )
    return None


def r2_no_owner(rec: NHIRecord, as_of: datetime, factors: list[Factor]) -> Violation | None:
    if rec.owner is None or not rec.owner.strip():
        return Violation(
            rule_id="R2", title="No accountable owner", severity=Severity.HIGH, evidence="owner field is empty"
        )
    return None


def r3_rotation_overdue(rec: NHIRecord, as_of: datetime, factors: list[Factor]) -> Violation | None:
    if rec.disabled or rec.credential_type in (CredentialType.SHORT_LIVED, CredentialType.FEDERATED):
        return None
    age = rotation_age_days(rec, as_of)
    if age is not None and age > ROTATION_OVERDUE_DAYS:
        return Violation(
            rule_id="R3",
            title="Credential rotation overdue",
            severity=Severity.HIGH,
            evidence=f"{age:.0f} days since last rotation (limit {ROTATION_OVERDUE_DAYS})",
        )
    return None


def r4_dormant_but_active(rec: NHIRecord, as_of: datetime, factors: list[Factor]) -> Violation | None:
    if rec.disabled:
        return None
    idle = dormant_days(rec, as_of)
    if idle is not None and idle > DORMANT_DAYS:
        return Violation(
            rule_id="R4",
            title="Dormant identity still enabled",
            severity=Severity.MEDIUM,
            evidence=f"unused for {idle:.0f} days but not disabled (limit {DORMANT_DAYS})",
        )
    return None


def r5_insufficient_telemetry(rec: NHIRecord, as_of: datetime, factors: list[Factor]) -> Violation | None:
    unknown = [f.name for f in factors if f.status == FactorStatus.UNKNOWN]
    if len(unknown) >= INSUFFICIENT_TELEMETRY_THRESHOLD:
        return Violation(
            rule_id="R5",
            title="Insufficient telemetry to assess safely",
            severity=Severity.MEDIUM,
            evidence=f"unknown: {', '.join(unknown)}",
        )
    return None


RULES: tuple[Rule, ...] = (
    r1_privileged_static_in_prod,
    r2_no_owner,
    r3_rotation_overdue,
    r4_dormant_but_active,
    r5_insufficient_telemetry,
)


def evaluate_rules(rec: NHIRecord, as_of: datetime, factors: list[Factor]) -> list[Violation]:
    return [v for rule in RULES if (v := rule(rec, as_of, factors)) is not None]
