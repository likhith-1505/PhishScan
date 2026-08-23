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

import asyncio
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


def normalize_record_value(rdtype: str, value: str) -> str | None:
    """Canonicalize one answer value, for every resolver implementation.

    Deliberately at the provider level rather than inside the default
    `resolve_fn`: normalization that lives in the I/O closure is normalization
    an injected `resolve_fn` skips, so the shape of the data would depend on
    which resolver produced it.

    Names are lowercased and stripped of the root dot. A resolver may return
    `NS1.EXAMPLE.COM.`, and without this the evidence list carried it verbatim
    while the graph — which canonicalizes — folded it into one node with
    `ns1.example.com`. The DNS panel then showed three nameservers where the
    graph showed one.

    TXT is left exactly as returned: its content is opaque and case-sensitive,
    and an SPF record is not a hostname.
    """
    stripped = value.strip()
    if not stripped:
        return None
    if rdtype == "TXT":
        return stripped
    return stripped.rstrip(".").lower() or None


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


@dataclass(frozen=True)
class _QueryOutcome:
    """What one record-type query established.

    `definitive` is the load-bearing part: it means the resolver gave a real
    answer about this name — data, NODATA, or NXDOMAIN. A timeout or a
    SERVFAIL establishes nothing, and must not be read as "this domain has no
    records of this type".
    """

    rdtype: str
    definitive: bool
    values: tuple[str, ...] = ()
    ttl: int = 0
    error_code: ProviderErrorCode | None = None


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

    async def _query(self, hostname: str, rdtype: str) -> _QueryOutcome:
        """One record-type query, classified by what it actually established."""
        log_extra = {"hostname": hostname, "record_type": rdtype}
        try:
            result = await self._resolve_fn(hostname, rdtype)
        except dns.exception.Timeout:
            logger.warning("dns query timed out", extra={**log_extra, "error_code": ProviderErrorCode.DNS_TIMEOUT})
            return _QueryOutcome(rdtype=rdtype, definitive=False, error_code=ProviderErrorCode.DNS_TIMEOUT)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            # Definitive, and normal: NXDOMAIN says the name does not exist,
            # NoAnswer says it exists with no records of this type. Most
            # domains have no AAAA or TXT.
            return _QueryOutcome(rdtype=rdtype, definitive=True)
        except dns.resolver.NoNameservers:
            # SERVFAIL/REFUSED from every nameserver tried. This establishes
            # nothing about the domain — it used to be grouped with NXDOMAIN
            # and NoAnswer above, so a resolution failure was reported as "this
            # domain has no records of this type".
            logger.warning(
                "dns query failed at every nameserver",
                extra={**log_extra, "error_code": ProviderErrorCode.DNS_RESOLUTION_FAILED},
            )
            return _QueryOutcome(
                rdtype=rdtype, definitive=False, error_code=ProviderErrorCode.DNS_RESOLUTION_FAILED
            )
        except dns.exception.DNSException as exc:
            logger.warning(
                "dns query failed",
                extra={**log_extra, "error_code": ProviderErrorCode.DNS_RESOLUTION_FAILED},
                exc_info=exc,
            )
            return _QueryOutcome(
                rdtype=rdtype, definitive=False, error_code=ProviderErrorCode.DNS_RESOLUTION_FAILED
            )

        return _QueryOutcome(rdtype=rdtype, definitive=True, values=result.values, ttl=result.ttl)

    async def lookup(self, hostname: str) -> DnsLookupResult:
        if not hostname or hostname.strip() != hostname:
            raise ProviderError(ProviderErrorCode.DNS_RESOLUTION_FAILED, "empty or malformed hostname")

        # Concurrent, not sequential. Each record type is an independent query
        # sharing no state, and they were being awaited one after another —
        # five round-trips of latency, and up to 25s of it at the default
        # 5s-per-query timeout. DNS also gates the ASN and live-TLS lookups,
        # which wait on its addresses, so that cost was paid by the whole
        # investigation.
        #
        # `gather` preserves input order, so records stay in `_RECORD_TYPES`
        # order and the result remains deterministic.
        outcomes = await asyncio.gather(*(self._query(hostname, rdtype) for rdtype in _RECORD_TYPES))

        if not any(outcome.definitive for outcome in outcomes):
            # Nothing was established about this name. Reporting zero records
            # here would be indistinguishable from a domain that genuinely has
            # none, which is a claim about the domain rather than about the
            # lookup. Timeout is reported when that is what actually happened;
            # otherwise the resolver failed for some other reason.
            timed_out = all(o.error_code is ProviderErrorCode.DNS_TIMEOUT for o in outcomes)
            code = ProviderErrorCode.DNS_TIMEOUT if timed_out else ProviderErrorCode.DNS_RESOLUTION_FAILED
            raise ProviderError(
                code, f"no DNS query for '{hostname}' returned a definitive answer"
            )

        records: list[DnsRecord] = []
        seen: set[tuple[str, str]] = set()
        for outcome in outcomes:
            for value in outcome.values:
                normalized = normalize_record_value(outcome.rdtype, value)
                if normalized is None:
                    continue
                key = (outcome.rdtype, normalized)
                if key in seen:
                    # A resolver returning the same answer twice is not two
                    # observations, and counting it twice inflates both the
                    # evidence list and the diagnostics record count.
                    continue
                seen.add(key)
                records.append(DnsRecord(type=outcome.rdtype, value=normalized, ttl=outcome.ttl))

        return DnsLookupResult(
            hostname=hostname,
            records=records,
            source=EnrichmentSource(provider="dns_resolver", retrieved_at=self._clock.now()),
        )
