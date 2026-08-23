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

from domain.investigation.diagnostics import ProviderDiagnostic, ProviderStatus
from providers.asn.interface import AsnProvider
from providers.ct.interface import CertificateTransparencyProvider, CertificateTransparencyResult
from providers.dns.interface import DnsLookupResult, DnsProvider
from providers.errors import ProviderError
from providers.rdap.interface import RdapProvider, RdapRegistrationStatus, RdapResult
from providers.source import is_simulated_provider
from providers.tls.interface import TlsCertificateProvider, TlsInspectionResult
from services.enrichment.models import EnrichmentResult

logger = logging.getLogger("phishscan.enrichment")


def _record_count(result: object) -> int | None:
    """How many records a provider returned, where that is meaningful.

    Explicit per type, because the previous version guessed by attribute name
    — the first of `records`/`certificates`/`san_names` that happened to be a
    list. Both certificate providers carry `san_names`, so a single
    certificate with 41 subject-alternative names was reported to the UI as
    "41 records", which reads as 41 certificates. Guessing was also fragile
    in itself: adding a field called `records` to any result would have
    silently changed that provider's meaning.

    `None` means the question does not apply to this provider, not zero:
    RDAP and ASN each return one indivisible answer about the target, and
    counting it would invite "1 record" alongside "8 records" as though they
    were the same unit.
    """
    if isinstance(result, DnsLookupResult):
        return len(result.records)
    if isinstance(result, RdapResult):
        # Zero means the registry answered and there is no registration, which
        # is what `EMPTY` reports. `None` for a registered domain: one
        # indivisible answer is not a count comparable to DNS's record tally.
        return 0 if result.registration_status is RdapRegistrationStatus.NOT_REGISTERED else None
    if isinstance(result, CertificateTransparencyResult | TlsInspectionResult):
        # Certificates, not names on them. Zero here means the lookup
        # completed and found no certificate, which is what `EMPTY` reports.
        return 1 if result.certificate is not None else 0
    return None


def _is_simulated(result: object) -> bool:
    """Whether a simulator produced this, read from the provider identity that
    actually returned it — never from configuration."""
    source = getattr(result, "source", None)
    provider = getattr(source, "provider", None)
    return isinstance(provider, str) and is_simulated_provider(provider)


class EnrichmentService:
    def __init__(
        self,
        dns_provider: DnsProvider,
        rdap_provider: RdapProvider,
        certificate_provider: CertificateTransparencyProvider,
        asn_provider: AsnProvider,
        tls_provider: TlsCertificateProvider,
    ) -> None:
        self._dns = dns_provider
        self._rdap = rdap_provider
        self._certificates = certificate_provider
        self._asn = asn_provider
        self._tls = tls_provider

    async def enrich(self, hostname: str, *, investigation_id: str | None = None) -> EnrichmentResult:
        """Gather DNS, registration, certificate, and network-ownership data for `hostname`.

        DNS is resolved first because two downstream lookups need its answer:
        the ASN lookup needs an IP, and live TLS inspection needs an address
        to connect to (it must never resolve one itself — see
        `providers/tls/live.py`). RDAP and certificate transparency have no
        such dependency and run alongside DNS.

        ASN and live TLS start the moment DNS answers, and run concurrently
        with RDAP and CT rather than behind them. That ordering is deliberate
        and was a real defect: awaiting all three of DNS/RDAP/CT before
        starting the second stage made ASN and live TLS wait on the *slowest*
        of the three, and certificate transparency is by far the most likely to
        be slow — it is two third-party log-search services queried in
        sequence. A degraded CT log therefore delayed the live TLS handshake,
        which is the stronger evidence of the two and depends on nothing CT
        knows. Measured: a 2s CT lookup pushed the live TLS connection 2s out
        for no reason at all.
        """
        dns_task = asyncio.create_task(self._safe_call("dns", hostname, investigation_id, self._dns.lookup(hostname)))
        rdap_task = asyncio.create_task(self._safe_call("rdap", hostname, investigation_id, self._rdap.lookup(hostname)))
        ct_task = asyncio.create_task(
            self._safe_call(
                "certificate_transparency", hostname, investigation_id, self._certificates.lookup(hostname)
            )
        )

        dns_result, dns_diag = await dns_task

        addresses = dns_result.ip_addresses if dns_result is not None else []
        dependent_tasks: list[asyncio.Task[tuple[Any, ProviderDiagnostic]]] = []
        if addresses:
            dependent_tasks = [
                asyncio.create_task(
                    self._safe_call("asn", hostname, investigation_id, self._asn.lookup(addresses[0]))
                ),
                asyncio.create_task(
                    self._safe_call("live_tls", hostname, investigation_id, self._tls.inspect(hostname, addresses))
                ),
            ]

        (rdap_result, rdap_diag), (ct_result, ct_diag) = await asyncio.gather(rdap_task, ct_task)
        diagnostics = [dns_diag, rdap_diag, ct_diag]

        asn_result = None
        tls_result = None
        if dependent_tasks:
            (asn_result, asn_diag), (tls_result, tls_diag) = await asyncio.gather(*dependent_tasks)
            diagnostics.extend([asn_diag, tls_diag])

        return EnrichmentResult(
            hostname=hostname,
            dns=dns_result,
            rdap=rdap_result,
            certificate_transparency=ct_result,
            asn=asn_result,
            live_tls=tls_result,
            diagnostics=diagnostics,
        )

    async def _safe_call[T](
        self, provider_name: str, hostname: str, investigation_id: str | None, coro: Coroutine[Any, Any, T]
    ) -> tuple[T | None, ProviderDiagnostic]:
        """Run a provider call, logging and swallowing failures rather than failing the whole investigation.

        One provider being unavailable should degrade evidence coverage, not
        take down the entire pipeline — see `FusionDetector` and
        `FindingEngine` for how missing data is reflected honestly instead
        of papered over. This is currently a uniform, fail-open policy for
        every provider, DNS included; extend it deliberately (not silently)
        if a future provider's failure needs to be treated as fatal.

        The returned `ProviderDiagnostic` is the real timing/outcome of
        *this* call — it's what `InvestigationDiagnostics` (see
        `domain/investigation/diagnostics.py`) is built from, not a log-only
        side effect anymore.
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
            duration_ms = round((time.monotonic() - started) * 1000, 1)
            log_extra["duration_ms"] = duration_ms
            log_extra["success"] = False
            log_extra["error_code"] = exc.code
            logger.warning("enrichment provider failed", extra=log_extra)
            return None, ProviderDiagnostic(
                provider=provider_name, status=ProviderStatus.FAILED, duration_ms=duration_ms, error_code=exc.code
            )
        except Exception:
            duration_ms = round((time.monotonic() - started) * 1000, 1)
            log_extra["duration_ms"] = duration_ms
            log_extra["success"] = False
            log_extra["error_code"] = "unclassified_error"
            logger.warning("enrichment provider failed", extra=log_extra, exc_info=True)
            return None, ProviderDiagnostic(
                provider=provider_name,
                status=ProviderStatus.FAILED,
                duration_ms=duration_ms,
                error_code="unclassified_error",
            )
        else:
            duration_ms = round((time.monotonic() - started) * 1000, 1)
            log_extra["duration_ms"] = duration_ms
            log_extra["success"] = True
            record_count = _record_count(result)
            simulated = _is_simulated(result)
            if simulated:
                status = ProviderStatus.SIMULATED
            elif record_count == 0:
                status = ProviderStatus.EMPTY
            else:
                status = ProviderStatus.OK
            log_extra["provider_status"] = status.value
            log_extra["record_count"] = record_count
            logger.info("enrichment provider completed", extra=log_extra)
            return result, ProviderDiagnostic(
                provider=provider_name, status=status, duration_ms=duration_ms, record_count=record_count
            )
