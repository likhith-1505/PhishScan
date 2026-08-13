"""MOCK DATA ONLY. See `mocks/profile.py` for the fabrication rules."""

from __future__ import annotations

from datetime import UTC, timedelta

from mocks.profile import build_domain_profile
from providers.rdap.interface import RdapProvider, RdapResult
from utils.clock import Clock, SystemClock


class MockRdapProvider(RdapProvider):
    """Deterministic, fabricated registration data — no network access."""

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def lookup(self, hostname: str) -> RdapResult:
        profile = build_domain_profile(hostname)
        registered_on = self._clock.now().replace(tzinfo=UTC) - timedelta(days=profile.domain_age_days)
        registrar = "NameCheap Discount Registrar" if profile.uses_free_tld else "Established Domain Registrar, LLC"

        return RdapResult(
            hostname=hostname,
            registrar=registrar,
            registered_on=registered_on,
            domain_age_days=profile.domain_age_days,
        )
