"""Real DNS resolution via `dnspython`'s async resolver.

Only ever resolves the exact hostname it is given — never an arbitrary URL
— and only ever *asks about* that name over DNS, never connects to whatever
it resolves to. That boundary is what keeps this safe even against a domain
that resolves to an internal/loopback/cloud-metadata address: we learn the
IP as a string and hand it to the ASN provider (which itself only ever
formats that IP into a DNS query, never opens a connection to it) — nothing
in this pipeline ever makes a TCP/HTTP connection to a target's resolved
infrastructure. See `backend/README.md`'s security section.

The DNS I/O boundary (`resolve_fn`) is dependency-injectable specifically so
`tests/test_dns_resolver_provider.py` can exercise all of this module's
parsing and error-handling logic without touching a real network.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import dns.asyncresolver
import dns.exception
import dns.resolver

from domain.infrastructure.models import DnsRecord
from providers.dns.interface import DnsLookupResult, DnsProvider
from providers.errors import ProviderError, ProviderErrorCode
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock

logger = logging.getLogger("phishscan.providers.dns")

# The minimum set the graph builder and findings engine actually use (A/AAAA
# for the IP node + ASN lookup, NS for the nameserver node) plus MX/TXT for
# parity with what the mock has always returned. Each is resolved
# independently — one record type having no answer, or timing out, does not
# stop the others from being resolved.
_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "NS", "MX", "TXT")


@dataclass(frozen=True)
class ResolvedRecordSet:
    """The provider's own minimal view of a DNS answer — deliberately not
    `dns.resolver.Answer` itself, so `resolve_fn` fakes in tests don't need
    to construct real dnspython objects."""

    ttl: int
    values: tuple[str, ...]


ResolveFn = Callable[[str, str], Awaitable[ResolvedRecordSet]]


def _extract_value(rdtype: str, rdata: object) -> str | None:
    if rdtype == "MX":
        exchange = str(getattr(rdata, "exchange", rdata)).rstrip(".")
        # A lone "." exchange is RFC 7505's explicit "this domain sends no mail".
        return exchange or None
    if rdtype == "TXT":
        strings = getattr(rdata, "strings", None)
        if strings:
            return b"".join(strings).decode("utf-8", errors="replace")
        return str(rdata) or None
    value = str(rdata).rstrip(".")
    return value or None


def _make_default_resolve_fn(timeout: float) -> ResolveFn:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    async def resolve(qname: str, rdtype: str) -> ResolvedRecordSet:
        answer = await resolver.resolve(qname, rdtype)
        ttl = answer.rrset.ttl if answer.rrset is not None else 0
        values = tuple(v for v in (_extract_value(rdtype, rdata) for rdata in answer) if v is not None)
        return ResolvedRecordSet(ttl=ttl, values=values)

    return resolve


class RealDnsProvider(DnsProvider):
    def __init__(
        self,
        *,
        timeout: float = 5.0,
        clock: Clock | None = None,
        resolve_fn: ResolveFn | None = None,
    ) -> None:
        self._timeout = timeout
        self._clock = clock or SystemClock()
        self._resolve_fn = resolve_fn or _make_default_resolve_fn(timeout)

    async def lookup(self, hostname: str) -> DnsLookupResult:
        if not hostname or hostname.strip() != hostname:
            raise ProviderError(ProviderErrorCode.DNS_RESOLUTION_FAILED, "empty or malformed hostname")

        records: list[DnsRecord] = []
        timeout_count = 0

        for rdtype in _RECORD_TYPES:
            try:
                result = await self._resolve_fn(hostname, rdtype)
            except dns.exception.Timeout:
                timeout_count += 1
                logger.warning(
                    "dns query timed out",
                    extra={"hostname": hostname, "record_type": rdtype, "error_code": ProviderErrorCode.DNS_TIMEOUT},
                )
                continue
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                # A definitive "no records of this type" — normal and common
                # (most domains have no AAAA/TXT), not a provider failure.
                continue
            except dns.exception.DNSException as exc:
                logger.warning(
                    "dns query failed",
                    extra={
                        "hostname": hostname,
                        "record_type": rdtype,
                        "error_code": ProviderErrorCode.DNS_RESOLUTION_FAILED,
                    },
                    exc_info=exc,
                )
                continue

            records.extend(DnsRecord(type=rdtype, value=value, ttl=result.ttl) for value in result.values)

        if timeout_count == len(_RECORD_TYPES):
            raise ProviderError(ProviderErrorCode.DNS_TIMEOUT, f"all DNS queries for '{hostname}' timed out")

        return DnsLookupResult(
            hostname=hostname,
            records=records,
            source=EnrichmentSource(provider="dns_resolver", retrieved_at=self._clock.now()),
        )
