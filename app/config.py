"""Runtime settings, read from environment variables with safe defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _int_env(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    value = int(raw)
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


@dataclass(frozen=True)
class Settings:
    db_path: str = "nhi_sentinel.db"
    token_ttl_seconds: int = 300
    challenge_ttl_seconds: int = 60
    auth_rate_limit_per_minute: int = 120
    bootstrap_admin_name: str | None = None
    bootstrap_admin_public_key: str | None = None

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            db_path=os.environ.get("NHI_DB_PATH", "nhi_sentinel.db"),
            token_ttl_seconds=_int_env("NHI_TOKEN_TTL_SECONDS", 300),
            challenge_ttl_seconds=_int_env("NHI_CHALLENGE_TTL_SECONDS", 60),
            auth_rate_limit_per_minute=_int_env("NHI_AUTH_RATE_LIMIT_PER_MINUTE", 120),
            bootstrap_admin_name=os.environ.get("NHI_BOOTSTRAP_ADMIN_NAME"),
            bootstrap_admin_public_key=os.environ.get("NHI_BOOTSTRAP_ADMIN_PUBKEY"),
        )
