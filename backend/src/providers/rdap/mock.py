"""MOCK DATA ONLY. See `mocks/profile.py` for the fabrication rules."""

from __future__ import annotations

from datetime import UTC, timedelta

from mocks.profile import build_domain_profile
from providers.rdap.interface import RdapProvider, RdapResult
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock


class MockRdapProvider(RdapProvider):
    """Deterministic, fabricated registration data — no network access."""

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def lookup(self, hostname: str) -> RdapResult:
        profile = build_domain_profile(hostname)
        now = self._clock.now().replace(tzinfo=UTC)
        registered_on = now - timedelta(days=profile.domain_age_days)
        registrar = "NameCheap Discount Registrar" if profile.uses_free_tld else "Established Domain Registrar, LLC"
        registrar_id = "146" if profile.uses_free_tld else "1068"  # fabricated but stable per profile branch
        ns1_suffix = "bulkdns-cheap.net" if profile.uses_free_tld else "cloudflare.com"

        return RdapResult(
            hostname=hostname,
            registrar=registrar,
            registered_on=registered_on,
            domain_age_days=profile.domain_age_days,
            expires_on=registered_on + timedelta(days=365),
            updated_on=registered_on,
            nameservers=[f"ns1.{ns1_suffix}", f"ns2.{ns1_suffix}"],
            status=["client transfer prohibited"],
            registrant_organization=None,  # realistically redacted for privacy on almost every domain
            registrar_id=registrar_id,
            source=EnrichmentSource(provider="mock_rdap", retrieved_at=now),
        )
