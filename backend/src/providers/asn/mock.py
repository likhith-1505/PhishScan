"""MOCK DATA ONLY.

Unlike the other mock providers, this one is seeded from the IP address
alone, not the domain profile — a real ASN lookup only ever sees an IP, so
the mock keeps that same boundary rather than reaching back into
domain-level context it wouldn't actually have.
"""

from __future__ import annotations

from mocks.seed import seed_for
from providers.asn.interface import AsnProvider, AsnResult
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock

_BULK_ORGS = (
    ("Bulk Hosting Networks Ltd.", "SC"),
    ("Anonymized Cloud Group", "SC"),
    ("Offshore Compute Partners", "PA"),
)
_ESTABLISHED_ORGS = (
    ("Established Cloud Provider, Inc.", "US"),
    ("Regional Fiber & Compute Co.", "US"),
    ("Continental Hosting Group", "DE"),
)


class MockAsnProvider(AsnProvider):
    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def lookup(self, ip_address: str) -> AsnResult:
        seed = seed_for(ip_address)
        asn = f"AS{20000 + (seed % 45000)}"
        is_bulk = seed % 3 == 0
        pool = _BULK_ORGS if is_bulk else _ESTABLISHED_ORGS
        organization, country = pool[seed % len(pool)]
        octet = seed % 256

        return AsnResult(
            ip_address=ip_address,
            asn=asn,
            organization=organization,
            country=country,
            prefix=f"{octet}.{(seed // 256) % 256}.0.0/16",
            source=EnrichmentSource(provider="mock_asn", retrieved_at=self._clock.now()),
        )
