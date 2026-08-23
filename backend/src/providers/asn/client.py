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
from typing import Literal

import dns.asyncresolver
import dns.exception
import dns.resolver

from providers.asn.interface import AsnProvider, AsnResult
from providers.errors import ProviderError, ProviderErrorCode
from providers.net_guard import is_public_address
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


# The 32-bit AS number space. A token outside it is not an ASN, whatever the
# provider called it.
_MAX_ASN = 4294967295


def _origin_query_name(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Build the Team Cymru "origin" query name for an already-parsed address.

    IPv4: `93.184.216.34` -> `34.216.184.93.origin.asn.cymru.com`
    IPv6: reversed-nibble form under `origin6.asn.cymru.com`.

    Takes a parsed address rather than a string so the query name can only ever
    be derived from something `ipaddress` already accepted — the name is built
    from the address object's own digits, never from caller text. See this
    module's docstring on why that matters.

    An IPv4-mapped IPv6 address (`::ffff:1.2.3.4`) is queried as the IPv4
    address it actually is. It previously took the IPv6 branch, where
    `.exploded` keeps the dotted-quad tail (`0000:...:ffff:1.2.3.4`), so
    stripping colons left the dots in place and reversing produced
    `4...3...2...1.f.f.f.f...` — a name with empty labels, which dnspython
    rejects with `EmptyLabel` from inside the resolver.
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        octets = ip.exploded.split(".")
        return ".".join(reversed(octets)) + ".origin.asn.cymru.com"

    nibbles = ".".join(reversed(ip.exploded.replace(":", "")))
    return f"{nibbles}.origin6.asn.cymru.com"


def _parse_asn_tokens(field: str) -> tuple[str, ...]:
    """Every AS number in an origin response's first field, validated.

    Team Cymru reports a multi-origin prefix as several space-separated AS
    numbers in this one field — `"13335 4134 | 1.1.1.0/24 | ..."`. Reading only
    the first was silently discarding real origins.

    Tokens that are not AS numbers are dropped rather than trusted. Unvalidated,
    a corrupt or truncated response turned straight into a fabricated identity:
    `"garbage | ..."` produced the ASN `ASgarbage`, a graph node `asn:ASgarbage`,
    and a follow-up query to `ASgarbage.asn.cymru.com`.
    """
    tokens: list[str] = []
    for raw in field.split():
        if not raw.isdigit():
            continue
        number = int(raw)
        if 0 <= number <= _MAX_ASN:
            tokens.append(f"AS{number}")
    return tuple(tokens)


def _parse_origin_response(field: str) -> tuple[tuple[str, ...], str | None, str | None]:
    """`"13335 | 172.66.144.0/20 | US | arin | 2015-02-25"` -> (asns, prefix, country)."""
    parts = [p.strip() for p in field.split("|")]
    asns = _parse_asn_tokens(parts[0]) if parts and parts[0] else ()
    prefix = parts[1] if len(parts) > 1 and parts[1] else None
    country = parts[2] if len(parts) > 2 and parts[2] else None
    return asns, prefix, country


def _validated_prefix(
    prefix: str | None, ip: ipaddress.IPv4Address | ipaddress.IPv6Address
) -> str | None:
    """The provider's prefix, but only if it is actually a fact about `ip`.

    It must parse as a network, be the same address family, and contain the
    address. A prefix failing any of those describes some other address, and
    passing it through attached a false network boundary to this observation —
    `10.0.0.0/8` and `2001:db8::/32` were both accepted verbatim for an
    observation of `1.1.1.1`. Dropped rather than fatal: the ASN itself is
    still a real observation without it.
    """
    if not prefix:
        return None
    try:
        network = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        logger.warning("discarding unparseable ASN prefix", extra={"prefix": prefix})
        return None
    if network.version != ip.version:
        logger.warning(
            "discarding ASN prefix of the wrong address family",
            extra={"prefix": prefix, "ip_version": ip.version},
        )
        return None
    if ip not in network:
        logger.warning(
            "discarding ASN prefix that does not contain the queried address",
            extra={"prefix": prefix, "ip_address": str(ip)},
        )
        return None
    return str(network)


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
            ip = ipaddress.ip_address(ip_address)
        except ValueError as exc:
            raise ProviderError(
                ProviderErrorCode.ASN_LOOKUP_FAILED, f"'{ip_address}' is not a valid IP address"
            ) from exc

        if not is_public_address(str(ip)):
            # Nothing announces a loopback, RFC 1918, link-local or CGNAT
            # address in the global routing table, so there is no ASN to find
            # and the question is not applicable rather than unanswered. It
            # gets its own code because the previous behaviour ran the query
            # anyway and reported the inevitable NXDOMAIN as "no announcing ASN
            # found for '10.0.0.5'" — indistinguishable from a public address
            # that genuinely is not announced.
            #
            # It also stopped sending a target's internal addressing to a third
            # party: a domain resolving to 10.x or 169.254.169.254 caused that
            # address to be encoded into a query name and looked up against
            # Team Cymru's public nameservers.
            raise ProviderError(
                ProviderErrorCode.ASN_NOT_APPLICABLE,
                f"'{ip}' is not a globally-routable address, so no ASN announces it",
            )

        canonical = str(ip)
        origin_query = _origin_query_name(ip)
        try:
            origin_answers = await self._lookup_txt(origin_query)
        except dns.exception.Timeout as exc:
            raise ProviderError(
                ProviderErrorCode.ASN_TIMEOUT, f"ASN origin lookup for '{canonical}' timed out"
            ) from exc
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
            # The registry answered and holds no origin for this address. A
            # finding about the address.
            raise ProviderError(
                ProviderErrorCode.ASN_NO_DATA, f"no announcing ASN found for '{canonical}'"
            ) from exc
        except dns.resolver.NoNameservers as exc:
            # SERVFAIL from every nameserver — we never got an answer at all.
            # A finding about us, and not the same thing as the address having
            # no origin.
            raise ProviderError(
                ProviderErrorCode.ASN_LOOKUP_FAILED,
                f"ASN origin lookup for '{canonical}' could not be resolved: {exc}",
            ) from exc
        except dns.exception.DNSException as exc:
            raise ProviderError(
                ProviderErrorCode.ASN_LOOKUP_FAILED, f"ASN origin lookup failed: {exc}"
            ) from exc

        if not origin_answers:
            raise ProviderError(
                ProviderErrorCode.ASN_NO_DATA, f"no announcing ASN found for '{canonical}'"
            )

        # Every origin across every answer. Team Cymru expresses a multi-origin
        # prefix both ways — several ASNs in one field, and occasionally several
        # TXT answers — so both are collected.
        origins: list[str] = []
        prefix_text: str | None = None
        country: str | None = None
        for answer in origin_answers:
            asns, answer_prefix, answer_country = _parse_origin_response(answer)
            origins.extend(a for a in asns if a not in origins)
            if prefix_text is None:
                prefix_text = answer_prefix
            if country is None:
                country = answer_country

        if not origins:
            raise ProviderError(
                ProviderErrorCode.ASN_INVALID_RESPONSE,
                f"ASN origin response for '{canonical}' contained no valid AS number",
            )

        # Deterministic, and deliberately not "whichever the resolver listed
        # first": DNS answer order is not stable, so first-reported selection
        # made the chosen ASN — and therefore the graph node identity — vary
        # between two lookups of the same address.
        ordered = tuple(sorted(origins, key=lambda a: int(a.removeprefix("AS"))))
        asn = ordered[0]
        selection: Literal["single", "lowest_asn"] = "single" if len(ordered) == 1 else "lowest_asn"
        if selection == "lowest_asn":
            logger.info(
                "address has multiple origin ASNs",
                extra={"ip_address": canonical, "origin_asns": list(ordered), "selected_asn": asn},
            )

        organization: str | None = None
        try:
            name_answers = await self._lookup_txt(f"{asn}.asn.cymru.com")
        except (dns.exception.Timeout, dns.exception.DNSException) as exc:
            # The org-name lookup is a nice-to-have on top of the ASN we already
            # have — losing it shouldn't fail the whole ASN lookup. It leaves
            # `organization` unset rather than restating the ASN as a name.
            logger.warning(
                "asn organization-name lookup failed",
                extra={"asn": asn, "ip_address": canonical},
                exc_info=exc,
            )
        else:
            if name_answers:
                organization = _parse_asn_name_response(name_answers[0])

        return AsnResult(
            ip_address=canonical,
            asn=asn,
            origin_asns=ordered,
            origin_selection=selection,
            organization=organization,
            country=country,
            prefix=_validated_prefix(prefix_text, ip),
            source=EnrichmentSource(provider="team_cymru", retrieved_at=self._clock.now()),
        )
