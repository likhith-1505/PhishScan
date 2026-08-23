"""Real certificate transparency enrichment via crt.sh.

crt.sh only ever sees certificates that were logged to a public CT log —
in practice, certificates issued by a publicly-trusted CA (Chrome and other
browsers require CT logging for those). A genuinely self-signed certificate
is essentially never logged, so `certificate is None` from this provider
means "no logged certificate found", not "no certificate" and not
"self-signed" — those are indistinguishable from here. See
`backend/README.md` for this and other provider limitations.

crt.sh is a free, unauthenticated, community-run service with no formal
uptime guarantee and no official JSON API contract — it can be slow or
briefly unavailable, and was observed being genuinely unstable while this
was built. That instability is exactly what the latency policy below exists
to contain:

- a short per-request timeout (`request_timeout`, default 3s)
- a small number of attempts (`max_attempts`, default 2), retried only on
  502/503/504/429 — the "upstream is having a bad moment" statuses, not a
  broad 5xx catch-all
- exponential backoff with jitter between attempts
- a hard overall time budget (`time_budget`, default 6s) enforced with
  `asyncio.wait_for` around the whole fetch, regardless of how the attempts
  and backoff above add up — this is the actual guarantee, not the per-
  attempt numbers, which describe the common case rather than the worst one

A CT failure of any kind is always non-fatal to the investigation as a
whole — see `services/enrichment/service.py` — and, critically, is now
bounded well below the ~20s+ this used to take when crt.sh was struggling.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from domain.infrastructure.canonicalize import related_domains_from_sans
from domain.infrastructure.models import CertificateInfo
from providers.ct.interface import CertificateTransparencyProvider, CertificateTransparencyResult
from providers.errors import ProviderError, ProviderErrorCode
from providers.http import NARROW_RETRYABLE_STATUSES, RetryOutcome, get_with_retry_tracked
from providers.source import EnrichmentSource
from providers.tls.hostname_match import certificate_covers_hostname
from utils.clock import Clock, SystemClock

logger = logging.getLogger("phishscan.providers.ct")

CRT_SH_BASE_URL = "https://crt.sh/"

# crt.sh can return thousands of historical log entries for a long-lived
# domain; only the most recent ones are relevant to "what does this domain's
# infrastructure look like right now".
_MAX_ENTRIES_CONSIDERED = 50
_MAX_RELATED_DOMAINS = 25

_JITTER_RATIO = 0.3


def _parse_crt_sh_datetime(value: str | None) -> datetime | None:
    """crt.sh timestamps look like "2023-01-01T00:00:00" — naive, always UTC."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _entry_names(entry: dict[str, Any]) -> list[str]:
    """Every DNS name a crt.sh entry lists, from its newline-delimited
    `name_value` plus the common name."""
    names: list[str] = []
    raw = entry.get("name_value")
    if isinstance(raw, str):
        names.extend(n.strip().lower() for n in raw.split("\n") if n.strip())
    common_name = entry.get("common_name")
    if isinstance(common_name, str) and common_name.strip():
        names.append(common_name.strip().lower())
    return names


def _entry_sort_key(entry: dict[str, Any]) -> str:
    return str(entry.get("entry_timestamp") or entry.get("not_before") or "")


class RealCrtShCertificateTransparencyProvider(CertificateTransparencyProvider):
    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        request_timeout: float = 3.0,
        max_attempts: int = 2,
        time_budget: float = 6.0,
        retry_backoff_seconds: float = 0.3,
        base_url: str = CRT_SH_BASE_URL,
        clock: Clock | None = None,
    ) -> None:
        self._client = http_client or httpx.AsyncClient()
        self._owns_client = http_client is None
        self._request_timeout = request_timeout
        self._max_attempts = max_attempts
        self._time_budget = time_budget
        self._retry_backoff_seconds = retry_backoff_seconds
        self._base_url = base_url
        self._clock = clock or SystemClock()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        started = time.monotonic()
        url = f"{self._base_url.rstrip('/')}/?q={quote(hostname)}&output=json"

        try:
            outcome = await asyncio.wait_for(self._fetch(url), timeout=self._time_budget)
        except TimeoutError as exc:
            duration_ms = round((time.monotonic() - started) * 1000, 1)
            logger.warning(
                "crt.sh exceeded its time budget",
                extra={
                    "hostname": hostname,
                    "ct_duration_ms": duration_ms,
                    "ct_status": "budget_exceeded",
                },
            )
            raise ProviderError(
                ProviderErrorCode.CT_TIMEOUT,
                f"crt.sh did not respond within the {self._time_budget}s budget for '{hostname}'",
            ) from exc
        except ProviderError:
            duration_ms = round((time.monotonic() - started) * 1000, 1)
            logger.warning(
                "crt.sh request failed",
                extra={"hostname": hostname, "ct_duration_ms": duration_ms, "ct_status": "error"},
            )
            raise

        duration_ms = round((time.monotonic() - started) * 1000, 1)
        response = outcome.response
        logger.info(
            "crt.sh request completed",
            extra={
                "hostname": hostname,
                "ct_duration_ms": duration_ms,
                "ct_attempt_count": outcome.attempts,
                "ct_status": response.status_code,
            },
        )

        content_type = response.headers.get("content-type", "")
        logger.info(
            "crt.sh response received",
            extra={
                "hostname": hostname,
                "ct_status": response.status_code,
                "ct_content_type": content_type,
                "ct_response_bytes": len(response.content),
                "ct_duration_ms": duration_ms,
            },
        )

        # The decision is made on the *body*, not the status alone.
        #
        # This used to accept any 404 as crt.sh's "no certificates found"
        # convention and return a successful empty result. crt.sh does answer
        # some query shapes that way, so the intent was sound — but the 404s
        # actually observed here come from the fronting web server and carry an
        # Apache HTML error page, which was being reported as "we looked and
        # this domain has no logged certificate". That is a materially
        # different claim from "we never got an answer", and an analyst reading
        # a certificate-less investigation needs to know which one it is.
        #
        # So a 404 is still accepted, but only when it carries a JSON array
        # that genuinely says "nothing found". An HTML error page under any
        # status is a failure.
        #
        # The status is checked *before* the body, and only 200 and 404 can
        # ever be successful. That ordering is the fix for a real defect: the
        # 404 exemption used to be expressed as "any non-200 whose body parses
        # as a JSON array", which silently extended it to every other status
        # too. A rate-limited (429) or overloaded (503) crt.sh answering with a
        # JSON body was reported as "we searched certificate transparency and
        # this domain has no logged certificate" — a finding about the domain
        # manufactured out of a finding about us. With Cert Spotter also down,
        # the failover collapsed a total CT outage to `no_data`, the one
        # conflation `interface.py` promises never happens.
        if response.status_code == 429:
            # Matches Cert Spotter's classification of the same condition, so
            # a rate limit reads as a rate limit whichever provider hit one.
            # `Retry-After` is reported, never slept on — see
            # `providers/http.py` for the bounded-retry policy.
            retry_after = response.headers.get("retry-after")
            raise ProviderError(
                ProviderErrorCode.CT_RATE_LIMITED,
                f"crt.sh rate limit reached{f' (retry after {retry_after})' if retry_after else ''}",
            )
        if response.status_code not in (200, 404):
            raise ProviderError(
                ProviderErrorCode.CT_UNAVAILABLE, f"crt.sh returned HTTP {response.status_code}"
            )

        is_json = "json" in content_type.lower() if content_type else False
        parsed_body: Any = None
        if is_json:
            try:
                parsed_body = response.json()
            except ValueError as exc:
                raise ProviderError(
                    ProviderErrorCode.CT_INVALID_RESPONSE, "crt.sh returned a non-JSON response"
                ) from exc

        if not isinstance(parsed_body, list):
            if response.status_code != 200:
                raise ProviderError(
                    ProviderErrorCode.CT_UNAVAILABLE, f"crt.sh returned HTTP {response.status_code}"
                )
            raise ProviderError(
                ProviderErrorCode.CT_INVALID_RESPONSE,
                f"crt.sh returned content-type '{content_type or "unset"}' rather than a JSON array",
            )

        records = parsed_body

        result = self._parse(hostname, records)
        logger.info(
            "crt.sh response parsed",
            extra={
                "hostname": hostname,
                "ct_raw_record_count": len(records),
                "ct_san_count": len(result.san_names),
                "ct_certificate_selected": result.certificate is not None,
            },
        )
        return result

    async def _fetch(self, url: str) -> RetryOutcome:
        try:
            return await get_with_retry_tracked(
                self._client,
                url,
                timeout=self._request_timeout,
                max_attempts=self._max_attempts,
                backoff_base_seconds=self._retry_backoff_seconds,
                retryable_statuses=NARROW_RETRYABLE_STATUSES,
                jitter_ratio=_JITTER_RATIO,
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise ProviderError(ProviderErrorCode.CT_TIMEOUT, f"crt.sh request timed out: {exc}") from exc

    def _parse(self, hostname: str, raw_entries: list[Any]) -> CertificateTransparencyResult:
        now = self._clock.now()
        entries = [e for e in raw_entries if isinstance(e, dict)]
        source = EnrichmentSource(provider="crt_sh", retrieved_at=now)

        if not entries:
            return CertificateTransparencyResult(
                hostname=hostname, certificate=None, related_domains=[], san_names=[],
                providers=["crt_sh"], source=source,
            )

        # crt.sh's `q=` is a substring-style identity search, so a response can
        # contain certificates that do not actually cover the queried host.
        # Scoping to those that do enforces exact-hostname semantics — matching
        # what Cert Spotter is asked for — and stops an unrelated certificate's
        # SAN list becoming "related domains" of this target.
        scoped = [e for e in entries if certificate_covers_hostname(hostname, _entry_names(e))]
        if not scoped:
            return CertificateTransparencyResult(
                hostname=hostname, certificate=None, related_domains=[], san_names=[],
                providers=["crt_sh"], source=source,
            )

        scoped.sort(key=_entry_sort_key, reverse=True)
        considered = scoped[:_MAX_ENTRIES_CONSIDERED]

        san_names: list[str] = []
        seen: set[str] = set()
        for entry in considered:
            name_value = entry.get("name_value")
            if not isinstance(name_value, str):
                continue
            for raw_name in name_value.split("\n"):
                name = raw_name.strip().lower()
                if name and name not in seen:
                    seen.add(name)
                    san_names.append(name)

        certificate: CertificateInfo | None = None
        certificate_id: str | None = None
        observed_at: datetime | None = None

        # Prefer a certificate that is *currently valid* — both endpoints of
        # its window straddle now — and fall back to the most recent entry
        # overall only if none is.
        #
        # This used to test `not_after > now` alone, which reads as "hasn't
        # expired". A certificate whose `not_before` is still in the future
        # satisfies that too, so a pre-issued or future-dated log entry
        # outranked the certificate actually in force and was reported as this
        # domain's certificate, with a `days_until_expiry` counting down from a
        # window that has not opened. Cert Spotter's `_select_certificate`
        # already required both bounds; the two providers disagreed about the
        # same evidence.
        candidates = considered
        currently_valid = [
            e
            for e in candidates
            if (nb := _parse_crt_sh_datetime(e.get("not_before"))) is not None
            and (na := _parse_crt_sh_datetime(e.get("not_after"))) is not None
            and nb <= now <= na
        ]
        ordered_candidates = currently_valid or candidates

        for entry in ordered_candidates:
            valid_from = _parse_crt_sh_datetime(entry.get("not_before"))
            valid_to = _parse_crt_sh_datetime(entry.get("not_after"))
            if valid_from is None or valid_to is None:
                continue
            issuer = str(entry.get("issuer_name") or "Unknown issuer")
            subject = str(entry.get("common_name") or hostname)
            serial_number = str(entry.get("serial_number") or entry.get("id") or "unknown")
            certificate = CertificateInfo(
                issuer=issuer,
                subject=subject,
                valid_from=valid_from,
                valid_to=valid_to,
                serial_number=serial_number,
                # crt.sh only observes certificates submitted to public CT
                # logs, which are — by construction — CA-issued, never
                # self-signed. See this module's docstring.
                is_self_signed=False,
                days_until_expiry=(valid_to - now).days,
            )
            cert_id = entry.get("id")
            certificate_id = str(cert_id) if cert_id is not None else None
            observed_at = _parse_crt_sh_datetime(entry.get("entry_timestamp"))
            break

        # A wildcard SAN is a *pattern*, not a hostname, and `*.example.com`
        # covers subdomains of the target rather than naming a related domain —
        # so it belongs in `san_names` (the raw observation) but not here.
        # Shared with Cert Spotter and the graph builder so all three agree on
        # what `related_domains` means — see `related_domains_from_sans`.
        related_domains = related_domains_from_sans(hostname, san_names, limit=_MAX_RELATED_DOMAINS)

        return CertificateTransparencyResult(
            hostname=hostname,
            certificate=certificate,
            related_domains=related_domains,
            providers=["crt_sh"],
            san_names=san_names,
            certificate_id=certificate_id,
            observed_at=observed_at,
            source=source,
        )
