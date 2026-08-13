"""Coordinates the provider calls needed to enrich a hostname.

`InvestigationService` (the orchestrator) depends on `EnrichmentService`
only — it has no idea DNS, RDAP, certificate transparency, or ASN lookups
are involved, let alone which vendor backs any of them. That knowledge
lives here and in `providers/*`.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Coroutine
from typing import Any

from providers.asn.interface import AsnProvider
from providers.ct.interface import CertificateTransparencyProvider
from providers.dns.interface import DnsProvider
from providers.rdap.interface import RdapProvider
from services.enrichment.models import EnrichmentResult

logger = logging.getLogger("phishscan.enrichment")


class EnrichmentService:
    def __init__(
        self,
        dns_provider: DnsProvider,
        rdap_provider: RdapProvider,
        certificate_provider: CertificateTransparencyProvider,
        asn_provider: AsnProvider,
    ) -> None:
        self._dns = dns_provider
        self._rdap = rdap_provider
        self._certificates = certificate_provider
        self._asn = asn_provider

    async def enrich(self, hostname: str) -> EnrichmentResult:
        """Gather DNS, registration, certificate, and network-ownership data for `hostname`.

        DNS is resolved first since ASN lookup needs an IP address; RDAP and
        certificate transparency have no such dependency and run alongside it.
        """
        dns_task = asyncio.create_task(self._safe_call("dns", self._dns.lookup(hostname)))
        rdap_task = asyncio.create_task(self._safe_call("rdap", self._rdap.lookup(hostname)))
        ct_task = asyncio.create_task(self._safe_call("certificate_transparency", self._certificates.lookup(hostname)))

        dns_result, rdap_result, ct_result = await asyncio.gather(dns_task, rdap_task, ct_task)

        asn_result = None
        if dns_result is not None and dns_result.ip_addresses:
            asn_result = await self._safe_call("asn", self._asn.lookup(dns_result.ip_addresses[0]))

        return EnrichmentResult(
            hostname=hostname,
            dns=dns_result,
            rdap=rdap_result,
            certificate_transparency=ct_result,
            asn=asn_result,
        )

    async def _safe_call[T](self, provider_name: str, coro: Coroutine[Any, Any, T]) -> T | None:
        """Run a provider call, logging and swallowing failures rather than failing the whole investigation.

        One provider being unavailable should degrade evidence coverage, not
        take down the entire pipeline — see `FusionDetector` and
        `FindingEngine` for how missing data is reflected honestly instead
        of papered over.
        """
        try:
            return await coro
        except Exception:
            logger.warning("enrichment provider failed", extra={"provider": provider_name}, exc_info=True)
            return None
