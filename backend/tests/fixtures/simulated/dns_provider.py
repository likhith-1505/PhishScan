"""MOCK DATA ONLY. Reads the coherent per-domain fixture — see `mocks/fixtures.py`."""

from __future__ import annotations

from tests.fixtures.simulated.fixtures import resolve_fixture

from domain.infrastructure.models import DnsRecord
from providers.dns.interface import DnsLookupResult, DnsProvider
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock


class MockDnsProvider(DnsProvider):
    """Deterministic, fabricated DNS records — no network access.

    Every record comes from the target's own `DomainFixture`, so the address
    it reports falls inside the ASN prefix the ASN mock reports, and the
    nameservers belong to the operator the registration mock names. Nothing
    here is derived independently of the rest of the investigation.
    """

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def lookup(self, hostname: str) -> DnsLookupResult:
        fixture = resolve_fixture(hostname)

        records = [
            *(DnsRecord(type="A", value=address, ttl=300) for address in fixture.ip_addresses),
            *(DnsRecord(type="AAAA", value=address, ttl=300) for address in fixture.ipv6_addresses),
            *(DnsRecord(type="NS", value=ns, ttl=3600) for ns in fixture.nameservers),
            *(DnsRecord(type="MX", value=host, ttl=3600) for host in fixture.mail_hosts),
            *(DnsRecord(type="TXT", value=txt, ttl=3600) for txt in fixture.txt_records),
        ]
        return DnsLookupResult(
            hostname=hostname,
            records=records,
            source=EnrichmentSource(provider="mock_dns", retrieved_at=self._clock.now()),
        )
