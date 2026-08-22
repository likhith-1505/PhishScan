"""Environment-based application configuration.

Everything has a working default so the service runs immediately after
`pip install -r requirements-dev.txt` with no `.env` file at all. Copy
`.env.example` to `.env` to override any of it.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PHISHSCAN_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"

    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # "mock" (default): deterministic, offline, fabricated enrichment data —
    # what every existing test and the frontend's demo flow relies on.
    # "real": live DNS resolution, RDAP, crt.sh, and Team Cymru ASN lookups.
    # See backend/README.md's "Enrichment" section before flipping this.
    enrichment_mode: Literal["mock", "real"] = "mock"

    provider_timeout_seconds: float = 5.0

    # Where completed investigations and generated reports are kept.
    # "sqlite" (default): durable across restarts, at `persistence_path`.
    # "memory": process-local, lost on restart — what the test suite uses,
    #           and a deliberate choice for a stateless/ephemeral deployment.
    persistence: Literal["sqlite", "memory"] = "sqlite"
    # Only meaningful when `persistence == "sqlite"`. The directory is
    # created if missing; the file must live on a writable volume for
    # history to survive a container restart (see docker-compose.yml).
    persistence_path: str = "var/phishscan.db"

    # crt.sh gets its own, tighter latency policy rather than sharing
    # `provider_timeout_seconds` — it was observed being genuinely unstable
    # during development, and a slow/flaky CT log must never be allowed to
    # dominate an investigation's total latency. See backend/README.md's
    # "Certificate transparency latency" section for the full rationale.
    # `ct_time_budget_seconds` is the hard ceiling (enforced with
    # `asyncio.wait_for`, not just "usually" respected); the other two
    # describe the normal-case behavior within that ceiling.
    ct_request_timeout_seconds: float = 3.0
    ct_max_attempts: int = 2
    ct_time_budget_seconds: float = 6.0

    # Enrichment provider credentials. None of the real providers wired up
    # so far (DNS, RDAP, crt.sh, Team Cymru) need one — all four are free,
    # unauthenticated services. Present so a future provider that *does*
    # need a key (e.g. MaxMind) can be dropped in without a config-shape change.
    dns_api_key: str | None = None
    rdap_api_key: str | None = None
    ct_api_key: str | None = None
    asn_api_key: str | None = None

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Process-wide settings singleton — `Settings()` reads the environment once."""
    return Settings()
