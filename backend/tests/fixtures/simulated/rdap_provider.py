"""MOCK DATA ONLY. Reads the coherent per-domain fixture — see `mocks/fixtures.py`."""

from __future__ import annotations

from datetime import UTC, timedelta

from tests.fixtures.simulated.fixtures import resolve_fixture

from providers.rdap.interface import RdapProvider, RdapResult
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock


class MockRdapProvider(RdapProvider):
    """Deterministic, fabricated registration data — no network access.

    The nameservers reported here are the same ones `MockDnsProvider`
    returns, because both read one fixture: registry-reported and
    DNS-observed delegation agreeing is the normal case, and the graph
    builder's DNS-then-RDAP preference should not silently mask a
    disagreement invented by two independent generators.
    """

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def lookup(self, hostname: str) -> RdapResult:
        fixture = resolve_fixture(hostname)
        now = self._clock.now().replace(tzinfo=UTC)
        registered_on = now - timedelta(days=fixture.domain_age_days)

        return RdapResult(
            hostname=hostname,
            registrar=fixture.registrar,
            registered_on=registered_on,
            domain_age_days=fixture.domain_age_days,
            # A domain registered within the last year is still inside its
            # first term, so it expires one year after it was created. An
            # older one has been renewed at some point, so it expires
            # somewhere in the coming year instead — registrations are
            # renewed, not left to lapse on their original anniversary.
            expires_on=(
                registered_on + timedelta(days=365)
                if fixture.domain_age_days < 365
                else now + timedelta(days=30 + (fixture.seed % 335))
            ),
            # Never before creation. A domain only days old has typically not
            # been touched since it was registered, which is itself a signal
            # worth being able to represent.
            updated_on=now - timedelta(days=min(fixture.domain_age_days, 30 + (fixture.seed % 300))),
            nameservers=list(fixture.nameservers),
            status=list(fixture.registration_status),
            registrant_organization=fixture.registrant_organization,
            registrar_id=fixture.registrar_id,
            source=EnrichmentSource(provider="mock_rdap", retrieved_at=now),
        )
