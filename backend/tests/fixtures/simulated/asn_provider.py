"""MOCK DATA ONLY. Reads the coherent per-domain fixture — see `mocks/fixtures.py`.

Unlike the other mocks this one is handed an IP address rather than a
hostname, which is the same boundary a real ASN provider works at. It
therefore looks the address up in the fixture registry by *address*, so the
ASN it reports is the one whose prefix that address genuinely falls inside —
rather than re-deriving an unrelated ASN from a hash of the address, which is
how an investigation used to end up claiming an IP was announced by a network
that does not contain it.
"""

from __future__ import annotations

import ipaddress

from tests.fixtures.simulated.fixtures import fixture_for_address

from providers.asn.interface import AsnProvider, AsnResult
from providers.errors import ProviderError, ProviderErrorCode
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock


class MockAsnProvider(AsnProvider):
    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def lookup(self, ip_address: str) -> AsnResult:
        try:
            ipaddress.ip_address(ip_address)
        except ValueError as exc:
            raise ProviderError(
                ProviderErrorCode.ASN_LOOKUP_FAILED, f"'{ip_address}' is not a valid IP address"
            ) from exc

        fixture = fixture_for_address(ip_address)
        return AsnResult(
            # Canonical, matching the real provider — the graph keys IP nodes
            # on the canonical form, so a fixture emitting the raw spelling
            # would silently stop matching for any non-canonical IPv6 input.
            ip_address=str(ipaddress.ip_address(ip_address)),
            origin_asns=(fixture.asn,),
            asn=fixture.asn,
            organization=fixture.asn_organization,
            country=fixture.asn_country,
            prefix=fixture.asn_prefix,
            source=EnrichmentSource(provider="mock_asn", retrieved_at=self._clock.now()),
        )
