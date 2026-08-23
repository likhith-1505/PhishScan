"""Coordinates the provider calls needed to enrich a hostname.

`InvestigationService` (the orchestrator) depends on `EnrichmentService`
only — it has no idea DNS, RDAP, certificate transparency, or ASN lookups
are involved, let alone which vendor backs any of them. That knowledge
lives here and in `providers/*`.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections.abc import Coroutine
from typing import Any

from domain.investigation.diagnostics import ProviderDiagnostic, ProviderStatus
from providers.asn.interface import AsnProvider
from providers.ct.interface import CertificateTransparencyProvider, CertificateTransparencyResult
from providers.dns.interface import DnsLookupResult, DnsProvider
from providers.errors import ProviderError, ProviderErrorCode
from providers.rdap.interface import RdapProvider, RdapRegistrationStatus, RdapResult
from providers.source import is_simulated_provider
from providers.tls.interface import TlsCertificateProvider, TlsInspectionResult
from services.enrichment.asn_coverage import (
    AsnCoverage,
    AsnCoverageStatus,
    AsnObservation,
    AsnObservationStatus,
    observation_status_for_error,
)
from services.enrichment.models import EnrichmentResult

logger = logging.getLogger("phishscan.enrichment")

# A domain behind a CDN routinely resolves to four or more addresses, and each
# one is an independent question. Bounded so a large answer set cannot turn a
# single investigation into a burst against a free service.
_ASN_CONCURRENCY = 4
# The ceiling on the whole ASN stage, mirroring the CT stage budget: a
# per-request timeout multiplied by an unbounded number of requests is not a
# bound on the stage.
_ASN_STAGE_BUDGET_SECONDS = 10.0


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

        addresses = self._unique_addresses(dns_result)
        asn_task: asyncio.Task[tuple[AsnCoverage, list[ProviderDiagnostic]]] | None = None
        tls_task: asyncio.Task[tuple[Any, ProviderDiagnostic]] | None = None
        if addresses:
            asn_task = asyncio.create_task(self._enrich_all_asns(hostname, investigation_id, addresses))
            tls_task = asyncio.create_task(
                self._safe_call("live_tls", hostname, investigation_id, self._tls.inspect(hostname, addresses))
            )

        (rdap_result, rdap_diag), (ct_result, ct_diag) = await asyncio.gather(rdap_task, ct_task)
        diagnostics = [dns_diag, rdap_diag, ct_diag]

        asn_coverage = AsnCoverage()
        tls_result = None
        if asn_task is not None and tls_task is not None:
            (asn_coverage, asn_diags), (tls_result, tls_diag) = await asyncio.gather(asn_task, tls_task)
            diagnostics.extend(asn_diags)
            diagnostics.append(tls_diag)

        return EnrichmentResult(
            hostname=hostname,
            dns=dns_result,
            rdap=rdap_result,
            certificate_transparency=ct_result,
            asn_coverage=asn_coverage,
            live_tls=tls_result,
            diagnostics=diagnostics,
        )

    @staticmethod
    def _unique_addresses(dns_result: DnsLookupResult | None) -> list[str]:
        """Every address DNS returned, deduplicated, in answer order.

        Canonicalized first, so one address spelled two ways (a compressed and
        an expanded IPv6 literal) is one lookup rather than two, and so the
        addresses match the identities the graph builds its IP nodes on.
        Anything that is not an IP literal is dropped rather than queried —
        the ASN provider rejects it anyway, but a malformed A record should not
        cost a round-trip or a failed diagnostic.
        """
        if dns_result is None:
            return []
        addresses: list[str] = []
        for raw in dns_result.ip_addresses:
            try:
                address = str(ipaddress.ip_address(raw.strip()))
            except ValueError:
                logger.warning("skipping malformed IP literal before ASN lookup", extra={"value": raw})
                continue
            if address not in addresses:
                addresses.append(address)
        return addresses

    async def _enrich_all_asns(
        self, hostname: str, investigation_id: str | None, addresses: list[str]
    ) -> tuple[AsnCoverage, list[ProviderDiagnostic]]:
        """One ASN lookup per observed address, concurrently.

        Concurrent because these are independent questions about independent
        addresses and a domain behind a CDN routinely has four or more; running
        them in sequence would multiply the ASN stage's latency by the number of
        A/AAAA records, and one slow address would hold up every other.

        Bounded by `_ASN_CONCURRENCY` so a domain with a large answer set cannot
        turn one investigation into a burst against a free service, and by
        `_ASN_STAGE_BUDGET_SECONDS` overall — the same shape as the CT stage
        budget, and for the same reason: a per-request timeout multiplied by an
        unbounded number of requests is not a bound.

        Failures are kept per-address rather than collapsing the stage. One
        address timing out says nothing about another, and dropping it would
        make "we asked and got nothing" indistinguishable from "we never asked".
        """
        semaphore = asyncio.Semaphore(_ASN_CONCURRENCY)

        async def observe(address: str) -> tuple[AsnObservation, ProviderDiagnostic]:
            async with semaphore:
                result, diagnostic = await self._safe_call(
                    "asn", hostname, investigation_id, self._asn.lookup(address)
                )
            if result is not None:
                return (
                    AsnObservation(
                        ip_address=address,
                        status=AsnObservationStatus.OK,
                        result=result,
                        duration_ms=diagnostic.duration_ms,
                    ),
                    diagnostic,
                )
            return (
                AsnObservation(
                    ip_address=address,
                    status=observation_status_for_error(diagnostic.error_code),
                    error_code=diagnostic.error_code,
                    duration_ms=diagnostic.duration_ms,
                ),
                diagnostic,
            )

        try:
            # `gather` preserves argument order regardless of completion order,
            # so the observations come back in DNS answer order and identical
            # evidence always serializes identically.
            pairs = await asyncio.wait_for(
                asyncio.gather(*(observe(address) for address in addresses)),
                timeout=_ASN_STAGE_BUDGET_SECONDS,
            )
        except TimeoutError:
            logger.warning(
                "asn stage exceeded its budget",
                extra={"investigation_id": investigation_id, "hostname": hostname, "address_count": len(addresses)},
            )
            return (
                AsnCoverage(
                    observations=[
                        AsnObservation(
                            ip_address=address,
                            status=AsnObservationStatus.TIMEOUT,
                            error_code=ProviderErrorCode.ASN_TIMEOUT,
                        )
                        for address in addresses
                    ]
                ),
                [
                    ProviderDiagnostic(
                        provider="asn",
                        status=ProviderStatus.FAILED,
                        duration_ms=round(_ASN_STAGE_BUDGET_SECONDS * 1000, 1),
                        error_code=ProviderErrorCode.ASN_TIMEOUT,
                    )
                ],
            )

        coverage = AsnCoverage(observations=[observation for observation, _ in pairs])
        per_address = [diagnostic for _, diagnostic in pairs]
        # Exactly one `asn` row, matching every other provider — the per-address
        # detail is expanded by the orchestrator from `asn_coverage`, the same
        # way CT's per-service rows are expanded from `ct.attempts`. Emitting
        # both here would have broken the one-row-per-provider invariant that
        # `test_one_diagnostic_per_provider_call` exists to hold.
        return coverage, [self._asn_stage_diagnostic(coverage, per_address)]

    @staticmethod
    def _asn_stage_diagnostic(
        coverage: AsnCoverage, per_address: list[ProviderDiagnostic]
    ) -> ProviderDiagnostic:
        """The stage-level rollup. `record_count` is distinct ASNs observed —
        certificates-not-SANs reasoning applied here: counting one ASN per
        address would report "4 records" for four addresses in one network."""
        status = {
            AsnCoverageStatus.ALL_SUCCESS: ProviderStatus.OK,
            AsnCoverageStatus.PARTIAL: ProviderStatus.OK,
            AsnCoverageStatus.ALL_FAILED: ProviderStatus.FAILED,
            AsnCoverageStatus.NO_APPLICABLE_IPS: ProviderStatus.EMPTY,
        }[coverage.status]
        # A rollup must not upgrade simulated work to a real lookup. Read from
        # the per-address rows, which each derive it from the identity of the
        # provider that actually answered.
        if per_address and all(d.status is ProviderStatus.SIMULATED for d in per_address):
            status = ProviderStatus.SIMULATED
        failed = [d for d in per_address if d.status is ProviderStatus.FAILED]
        return ProviderDiagnostic(
            provider="asn",
            status=status,
            duration_ms=round(max((d.duration_ms for d in per_address), default=0.0), 1),
            record_count=len(coverage.distinct_asns),
            error_code=failed[0].error_code if status is ProviderStatus.FAILED and failed else None,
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
