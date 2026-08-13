"""Coordinates the provider calls needed to enrich a hostname.

`InvestigationService` (the orchestrator) depends on `EnrichmentService`
only — it has no idea DNS, RDAP, certificate transparency, or ASN lookups
are involved, let alone which vendor backs any of them. That knowledge
lives here and in `providers/*`.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Coroutine
from typing import Any

from providers.asn.interface import AsnProvider
from providers.ct.interface import CertificateTransparencyProvider
from providers.dns.interface import DnsProvider
from providers.errors import ProviderError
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

    async def enrich(self, hostname: str, *, investigation_id: str | None = None) -> EnrichmentResult:
        """Gather DNS, registration, certificate, and network-ownership data for `hostname`.

        DNS is resolved first since ASN lookup needs an IP address; RDAP and
        certificate transparency have no such dependency and run alongside it.
        """
        dns_task = asyncio.create_task(self._safe_call("dns", hostname, investigation_id, self._dns.lookup(hostname)))
        rdap_task = asyncio.create_task(self._safe_call("rdap", hostname, investigation_id, self._rdap.lookup(hostname)))
        ct_task = asyncio.create_task(
            self._safe_call(
                "certificate_transparency", hostname, investigation_id, self._certificates.lookup(hostname)
            )
        )

        dns_result, rdap_result, ct_result = await asyncio.gather(dns_task, rdap_task, ct_task)

        asn_result = None
        if dns_result is not None and dns_result.ip_addresses:
            asn_result = await self._safe_call(
                "asn", hostname, investigation_id, self._asn.lookup(dns_result.ip_addresses[0])
            )

        return EnrichmentResult(
            hostname=hostname,
            dns=dns_result,
            rdap=rdap_result,
            certificate_transparency=ct_result,
            asn=asn_result,
        )

    async def _safe_call[T](
        self, provider_name: str, hostname: str, investigation_id: str | None, coro: Coroutine[Any, Any, T]
    ) -> T | None:
        """Run a provider call, logging and swallowing failures rather than failing the whole investigation.

        One provider being unavailable should degrade evidence coverage, not
        take down the entire pipeline — see `FusionDetector` and
        `FindingEngine` for how missing data is reflected honestly instead
        of papered over. This is currently a uniform, fail-open policy for
        every provider, DNS included; extend it deliberately (not silently)
        if a future provider's failure needs to be treated as fatal.
        """
        started = time.monotonic()
        log_extra: dict[str, Any] = {
            "investigation_id": investigation_id,
            "provider": provider_name,
            "operation": "lookup",
            "hostname": hostname,
        }
        try:
            result = await coro
        except ProviderError as exc:
            log_extra["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
            log_extra["success"] = False
            log_extra["error_code"] = exc.code
            logger.warning("enrichment provider failed", extra=log_extra)
            return None
        except Exception:
            log_extra["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
            log_extra["success"] = False
            log_extra["error_code"] = "unclassified_error"
            logger.warning("enrichment provider failed", extra=log_extra, exc_info=True)
            return None
        else:
            log_extra["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
            log_extra["success"] = True
            logger.info("enrichment provider completed", extra=log_extra)
            return result
