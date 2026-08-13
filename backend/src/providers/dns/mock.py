"""MOCK DATA ONLY. See `mocks/profile.py` for the fabrication rules."""

from __future__ import annotations

from domain.infrastructure.models import DnsRecord
from mocks.profile import build_domain_profile, mock_ip_for
from providers.dns.interface import DnsLookupResult, DnsProvider
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock


def _nameservers(uses_free_tld: bool) -> tuple[str, str]:
    if uses_free_tld:
        return "ns1.bulkdns-cheap.net", "ns2.bulkdns-cheap.net"
    return "ns1.cloudflare.com", "ns2.cloudflare.com"


class MockDnsProvider(DnsProvider):
    """Deterministic, fabricated DNS records — no network access."""

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def lookup(self, hostname: str) -> DnsLookupResult:
        profile = build_domain_profile(hostname)
        ns1, ns2 = _nameservers(profile.uses_free_tld)
        mail_host = "mail.bulkdns-cheap.net" if profile.uses_free_tld else "aspmx.l.google.com"

        records = [
            DnsRecord(type="A", value=mock_ip_for(hostname), ttl=300),
            DnsRecord(type="NS", value=ns1, ttl=3600),
            DnsRecord(type="NS", value=ns2, ttl=3600),
            DnsRecord(type="MX", value=mail_host, ttl=3600),
            DnsRecord(type="TXT", value="v=spf1 -all", ttl=3600),
        ]
        return DnsLookupResult(
            hostname=hostname,
            records=records,
            source=EnrichmentSource(provider="mock_dns", retrieved_at=self._clock.now()),
        )
