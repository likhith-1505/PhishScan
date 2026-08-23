"""Composes the CT providers: try the primary, fall back to the secondary.

Certificate transparency is the one enrichment source with two independent
implementations, because it is the one that kept being unavailable: crt.sh is
a single community-run service with no uptime guarantee, and was returning
502s throughout the period this was built.

This is a `CertificateTransparencyProvider` itself, so nothing above it — the
enrichment service, the graph builder, the API — knows there is more than one
CT source. What changes is the result's `providers` list and its `attempts`,
which record what each one actually did.

**Fallback semantics**, exhaustively:

| primary | secondary | outcome |
| --- | --- | --- |
| certificate found | *not called* | `available`, via primary |
| failed (timeout/5xx/malformed/rate-limited) | called | whatever the secondary returns |
| **no certificates** | **called** | see below |
| failed | failed | `unavailable` — no certificate |
| no certificates | no certificates | `no_data` — no certificate |

The empty case is the one that needed a decision. An empty result from one
log-search service is weak evidence that no certificate exists: crt.sh and
Cert Spotter index overlapping but different sets of CT logs, with different
retention. So an empty primary *does* trigger the secondary — the cost is one
extra request on a domain that genuinely has no certificates, and the benefit
is not reporting "no CT evidence" on the strength of one incomplete index.

`unavailable` and `no_data` are never collapsed. "The logs hold nothing for
this domain" is a finding about the domain; "we could not reach the logs" is a
finding about us, and a certificate-less investigation has to be able to say
which it is.

**On multi-provider provenance.** `CertificateTransparencyResult.providers` is
a list, and the natural expectation is that a certificate seen by both services
would name both. In this strategy that situation cannot arise: the secondary is
only queried when the primary produced no certificate, so the two never hold
one simultaneously. `providers` therefore always names exactly the service that
answered — which is the honest reading, and the alternative (querying both
every time to collect corroboration) would double the load on two free services
to record a fact nothing currently uses. If corroboration becomes worth having,
it needs a deliberate always-query-both mode, not a merge that silently never
fires.

**Latency.** The two are queried in sequence, so the stage costs the primary
plus the secondary. `stage_budget_seconds` is the ceiling on that total,
enforced here with `asyncio.wait_for` around each provider using whatever
remains — so the bound is a property of the CT stage rather than something
each provider has to remember to impose on itself. A secondary reached with no
budget left is recorded as `UNAVAILABLE`, never `NO_DATA`: it was never asked,
so it has said nothing about the domain.

Nothing here manufactures a certificate. If both providers fail, the result
carries `certificate=None` and a status saying so.
"""

from __future__ import annotations

import asyncio
import logging
import time

from providers.ct.interface import (
    CertificateTransparencyAttempt,
    CertificateTransparencyProvider,
    CertificateTransparencyResult,
    CertificateTransparencyStatus,
)
from providers.errors import ProviderError, ProviderErrorCode
from utils.clock import Clock, SystemClock

logger = logging.getLogger("phishscan.providers.ct.failover")


class FailoverCertificateTransparencyProvider(CertificateTransparencyProvider):
    def __init__(
        self,
        primary: CertificateTransparencyProvider,
        secondary: CertificateTransparencyProvider,
        *,
        primary_name: str,
        secondary_name: str,
        stage_budget_seconds: float = 12.0,
        clock: Clock | None = None,
    ) -> None:
        self._primary = primary
        self._secondary = secondary
        self._primary_name = primary_name
        self._secondary_name = secondary_name
        self._stage_budget_seconds = stage_budget_seconds
        self._clock = clock or SystemClock()

    async def aclose(self) -> None:
        for provider in (self._primary, self._secondary):
            aclose = getattr(provider, "aclose", None)
            if aclose is not None:
                await aclose()

    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        deadline = time.monotonic() + self._stage_budget_seconds
        primary_result, primary_attempt = await self._attempt(
            self._primary, self._primary_name, hostname, deadline
        )

        if primary_result is not None and primary_result.certificate is not None:
            # The primary answered with a certificate. Not calling the
            # secondary is deliberate: it is a third-party service and there is
            # nothing to gain from a second request for evidence we already
            # have.
            return self._finalize(primary_result, [primary_attempt], CertificateTransparencyStatus.AVAILABLE)

        secondary_result, secondary_attempt = await self._attempt(
            self._secondary, self._secondary_name, hostname, deadline
        )
        attempts = [primary_attempt, secondary_attempt]

        if secondary_result is not None and secondary_result.certificate is not None:
            return self._finalize(secondary_result, attempts, CertificateTransparencyStatus.AVAILABLE)

        # Neither found a certificate. Distinguish "asked and there is nothing"
        # from "could not ask".
        answered = [r for r in (primary_result, secondary_result) if r is not None]
        if answered:
            # At least one provider genuinely searched and found nothing. Keep
            # whichever result carries SAN names, if either does.
            best = max(answered, key=lambda r: len(r.san_names))
            return self._finalize(best, attempts, CertificateTransparencyStatus.NO_DATA)

        raise ProviderError(
            ProviderErrorCode.CT_UNAVAILABLE,
            f"no certificate transparency provider could be reached for '{hostname}'",
        )

    async def _attempt(
        self,
        provider: CertificateTransparencyProvider,
        name: str,
        hostname: str,
        deadline: float,
    ) -> tuple[CertificateTransparencyResult | None, CertificateTransparencyAttempt]:
        started = time.monotonic()
        remaining = deadline - started
        if remaining <= 0:
            # The primary consumed the whole stage budget. Recorded as an
            # attempt that did not happen rather than silently skipped, and
            # never as `NO_DATA` — this provider was never asked, so it has
            # said nothing about whether the domain has a logged certificate.
            logger.warning(
                "certificate transparency stage budget exhausted before provider was tried",
                extra={"hostname": hostname, "ct_provider": name},
            )
            return None, CertificateTransparencyAttempt(
                provider=name,
                status=CertificateTransparencyStatus.UNAVAILABLE,
                duration_ms=0.0,
                error_code=ProviderErrorCode.CT_TIMEOUT,
            )
        try:
            result = await asyncio.wait_for(provider.lookup(hostname), timeout=remaining)
        except TimeoutError:
            # The stage-level ceiling, above whatever budget each provider
            # enforces for itself. It exists so the bound is a property of the
            # CT stage rather than of every provider remembering to have one:
            # a future provider wired in here is bounded whether or not its
            # own implementation is careful.
            duration_ms = round((time.monotonic() - started) * 1000, 1)
            logger.warning(
                "certificate transparency provider exceeded the stage budget",
                extra={"hostname": hostname, "ct_provider": name, "ct_duration_ms": duration_ms},
            )
            return None, CertificateTransparencyAttempt(
                provider=name,
                status=CertificateTransparencyStatus.UNAVAILABLE,
                duration_ms=duration_ms,
                error_code=ProviderErrorCode.CT_TIMEOUT,
            )
        except ProviderError as exc:
            duration_ms = round((time.monotonic() - started) * 1000, 1)
            logger.warning(
                "certificate transparency provider failed",
                extra={
                    "hostname": hostname,
                    "ct_provider": name,
                    "error_code": exc.code,
                    "ct_duration_ms": duration_ms,
                },
            )
            return None, CertificateTransparencyAttempt(
                provider=name,
                status=CertificateTransparencyStatus.UNAVAILABLE,
                duration_ms=duration_ms,
                error_code=exc.code,
            )

        duration_ms = round((time.monotonic() - started) * 1000, 1)
        found = result.certificate is not None
        return result, CertificateTransparencyAttempt(
            provider=name,
            status=(
                CertificateTransparencyStatus.AVAILABLE if found else CertificateTransparencyStatus.NO_DATA
            ),
            duration_ms=duration_ms,
            record_count=1 if found else 0,
        )

    def _finalize(
        self,
        result: CertificateTransparencyResult,
        attempts: list[CertificateTransparencyAttempt],
        status: CertificateTransparencyStatus,
    ) -> CertificateTransparencyResult:
        # `source` stays the provider that actually answered — provenance must
        # name the service whose data this is, not the composite wrapper.
        return result.model_copy(update={"attempts": attempts, "status": status})
