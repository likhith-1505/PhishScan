"""Real IP -> ASN enrichment via Team Cymru's public DNS-based whois service.

Chosen over MaxMind GeoLite for the first real implementation because it
needs no account, no license key, and no local database file to download
and keep updated — two plain DNS TXT queries, which fits this environment
with zero new infrastructure. `AsnProvider` is still the abstraction
`EnrichmentService` depends on, so a MaxMind-backed (or any other)
implementation can be dropped in later without touching anything above it.

Protocol reference: https://team-cymru.com/community-services/ip-asn-mapping/
Two lookups, both plain DNS TXT queries:
  1. `<reversed-ip>.origin.asn.cymru.com` (or `.origin6.` for IPv6)
     -> "ASN | prefix | country | registry | allocated"
  2. `AS<asn>.asn.cymru.com`
     -> "ASN | country | registry | allocated | AS Name"
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Awaitable, Callable

import dns.asyncresolver
import dns.exception
import dns.resolver

from providers.asn.interface import AsnProvider, AsnResult
from providers.errors import ProviderError, ProviderErrorCode
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock

logger = logging.getLogger("phishscan.providers.asn")

TxtLookupFn = Callable[[str], Awaitable[tuple[str, ...]]]


def _make_default_txt_lookup(timeout: float) -> TxtLookupFn:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    async def lookup_txt(qname: str) -> tuple[str, ...]:
        answer = await resolver.resolve(qname, "TXT")
        return tuple(b"".join(rdata.strings).decode("ascii", errors="replace") for rdata in answer)

    return lookup_txt


def _origin_query_name(ip_address: str) -> str:
    """Build the Team Cymru "origin" query name for `ip_address`.

    IPv4: `93.184.216.34` -> `34.216.184.93.origin.asn.cymru.com`
    IPv6: reversed-nibble form under `origin6.asn.cymru.com`.
    """
    ip = ipaddress.ip_address(ip_address)
    if isinstance(ip, ipaddress.IPv4Address):
        octets = ip_address.split(".")
        return ".".join(reversed(octets)) + ".origin.asn.cymru.com"

    exploded = ip.exploded.replace(":", "")
    nibbles = ".".join(reversed(exploded))
    return f"{nibbles}.origin6.asn.cymru.com"


def _parse_origin_response(field: str) -> tuple[str, str | None, str | None]:
    """`"13335 | 172.66.144.0/20 | US | arin | 2015-02-25"` -> (asn, prefix, country)."""
    parts = [p.strip() for p in field.split("|")]
    asn = parts[0].split()[0] if parts and parts[0] else ""
    prefix = parts[1] if len(parts) > 1 and parts[1] else None
    country = parts[2] if len(parts) > 2 and parts[2] else None
    return asn, prefix, country


def _parse_asn_name_response(fields: str) -> str | None:
    """`"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"` -> org name."""
    parts = [p.strip() for p in fields.split("|")]
    return parts[4] if len(parts) > 4 and parts[4] else None


class RealAsnProvider(AsnProvider):
    def __init__(
        self,
        *,
        timeout: float = 5.0,
        clock: Clock | None = None,
        lookup_txt: TxtLookupFn | None = None,
    ) -> None:
        self._timeout = timeout
        self._clock = clock or SystemClock()
        self._lookup_txt = lookup_txt or _make_default_txt_lookup(timeout)

    async def lookup(self, ip_address: str) -> AsnResult:
        try:
            ipaddress.ip_address(ip_address)
        except ValueError as exc:
            raise ProviderError(ProviderErrorCode.ASN_LOOKUP_FAILED, f"'{ip_address}' is not a valid IP address") from exc

        origin_query = _origin_query_name(ip_address)
        try:
            origin_answers = await self._lookup_txt(origin_query)
        except dns.exception.Timeout as exc:
            raise ProviderError(ProviderErrorCode.ASN_TIMEOUT, f"ASN origin lookup for '{ip_address}' timed out") from exc
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers) as exc:
            raise ProviderError(
                ProviderErrorCode.ASN_LOOKUP_FAILED, f"no announcing ASN found for '{ip_address}'"
            ) from exc
        except dns.exception.DNSException as exc:
            raise ProviderError(ProviderErrorCode.ASN_LOOKUP_FAILED, f"ASN origin lookup failed: {exc}") from exc

        if not origin_answers:
            raise ProviderError(ProviderErrorCode.ASN_LOOKUP_FAILED, f"no announcing ASN found for '{ip_address}'")

        asn, prefix, country = _parse_origin_response(origin_answers[0])
        if not asn:
            raise ProviderError(ProviderErrorCode.ASN_LOOKUP_FAILED, f"malformed ASN origin response for '{ip_address}'")

        organization = f"AS{asn}"
        try:
            name_answers = await self._lookup_txt(f"AS{asn}.asn.cymru.com")
        except (dns.exception.Timeout, dns.exception.DNSException) as exc:
            # The org-name lookup is a nice-to-have on top of the ASN we already
            # have — losing it shouldn't fail the whole ASN lookup.
            logger.warning("asn organization-name lookup failed", extra={"asn": asn, "ip_address": ip_address}, exc_info=exc)
        else:
            if name_answers:
                organization = _parse_asn_name_response(name_answers[0]) or organization

        return AsnResult(
            ip_address=ip_address,
            asn=f"AS{asn}",
            organization=organization,
            country=country,
            prefix=prefix,
            source=EnrichmentSource(provider="team_cymru", retrieved_at=self._clock.now()),
        )
