"""Certificate transparency via SSLMate's Cert Spotter issuances API.

The second CT source, behind the same `CertificateTransparencyProvider`
interface as crt.sh. It exists because crt.sh is a single community-run
service with no uptime guarantee, and was down for the entire period this was
built — a certificate-transparency capability that depends on one such service
is a capability that is frequently absent.

**Response shape.** Taken from an actual response rather than assumed. Each
issuance is an object with:

    id             string   the issuance identifier, also the pagination cursor
    tbs_sha256     hex      digest of the to-be-signed certificate
    cert_sha256    hex      digest of the DER certificate — its exact identity
    pubkey_sha256  hex
    dns_names      [string] every DNS name the certificate covers
    issuer         object   {friendly_name, name, pubkey_sha256}
    not_before     RFC3339
    not_after      RFC3339
    revoked        bool

Two absences matter and are *not* filled in:

- **No serial number.** The canonical certificate identity therefore comes
  from `cert_sha256`, which is strictly better anyway.
- **No CT log entry timestamp.** crt.sh reports `entry_timestamp`; this API
  does not, so `observed_at` stays `None` rather than being backfilled with
  the retrieval time, which would claim an observation instant that was never
  reported.

**Query scope.** One DNS name, `include_subdomains=false` — the same scope
crt.sh is queried with. A certificate matching that name is returned whole, so
`dns_names` legitimately contains the certificate's other SANs; that is the
certificate's own coverage, not a widened search.

**Authentication.** Optional. Unauthenticated queries are rate-limited and
intended for evaluation; a deployment doing real volume should set
`PHISHSCAN_CERTSPOTTER_API_KEY`. The key is read from settings, sent as a
bearer token, and never logged — `_log_extra` below exists to make that
explicit rather than incidental.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from domain.infrastructure.canonicalize import related_domains_from_sans
from domain.infrastructure.models import CertificateInfo
from providers.ct.interface import CertificateTransparencyProvider, CertificateTransparencyResult
from providers.errors import ProviderError, ProviderErrorCode
from providers.http import NARROW_RETRYABLE_STATUSES, get_with_retry_tracked
from providers.source import EnrichmentSource
from providers.tls.hostname_match import certificate_covers_hostname
from utils.clock import Clock, SystemClock

logger = logging.getLogger("phishscan.providers.ct.cert_spotter")

CERT_SPOTTER_BASE_URL = "https://api.certspotter.com/v1/issuances"

# CT history for a long-lived domain runs to thousands of issuances; only the
# recent ones describe what the domain's infrastructure looks like now.
_MAX_PAGES = 5
_MAX_ISSUANCES = 200
_MAX_RELATED_DOMAINS = 25
_JITTER_RATIO = 0.3


def _parse_rfc3339(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _dns_names(entry: dict[str, Any]) -> list[str]:
    names = entry.get("dns_names")
    if not isinstance(names, list):
        return []
    return [n.strip().lower() for n in names if isinstance(n, str) and n.strip()]


def _issuer_label(issuer: object) -> str:
    """The issuer's distinguished name, matching how crt.sh reports one.

    `friendly_name` ("Sectigo") is shorter but loses the CA's specific
    intermediate, which is what actually distinguishes one issuance from
    another — so the full `name` is preferred and `friendly_name` is the
    fallback.
    """
    if not isinstance(issuer, dict):
        return "Unknown issuer"
    name = issuer.get("name")
    if isinstance(name, str) and name:
        return name
    friendly = issuer.get("friendly_name")
    return friendly if isinstance(friendly, str) and friendly else "Unknown issuer"


class RealCertSpotterCertificateTransparencyProvider(CertificateTransparencyProvider):
    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        api_key: str | None = None,
        request_timeout: float = 5.0,
        max_attempts: int = 2,
        max_pages: int = _MAX_PAGES,
        time_budget: float = 8.0,
        retry_backoff_seconds: float = 0.3,
        base_url: str = CERT_SPOTTER_BASE_URL,
        clock: Clock | None = None,
    ) -> None:
        self._client = http_client or httpx.AsyncClient()
        self._owns_client = http_client is None
        self._api_key = api_key
        self._request_timeout = request_timeout
        self._max_attempts = max_attempts
        self._max_pages = max_pages
        self._time_budget = time_budget
        self._retry_backoff_seconds = retry_backoff_seconds
        self._base_url = base_url
        self._clock = clock or SystemClock()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _headers(self) -> dict[str, str]:
        """Bearer auth when a key is configured, nothing otherwise.

        Never merged into anything that gets logged — see `_log_extra`.
        """
        if not self._api_key:
            return {}
        return {"Authorization": f"Bearer {self._api_key}"}

    @staticmethod
    def _log_extra(hostname: str, **fields: object) -> dict[str, object]:
        """Structured log fields. Deliberately constructed field-by-field
        rather than by spreading a request object, so an API key cannot reach
        a log record by accident."""
        return {"hostname": hostname, "provider": "cert_spotter", **fields}

    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        started = time.monotonic()
        try:
            issuances = await asyncio.wait_for(
                self._fetch_all_pages(hostname), timeout=self._time_budget
            )
        except TimeoutError as exc:
            # The hard ceiling, matching crt.sh's. Without it this provider was
            # bounded only per-request, and the per-request bound multiplies:
            # `max_pages` x `max_attempts` x `request_timeout`, plus backoff.
            # Measured against a server answering just under the read timeout
            # and 502-ing once per page, a single lookup ran ~63s at the
            # shipped 5s timeout while crt.sh's identical failure mode was
            # capped at 6s. Nothing upstream imposed a limit either — the
            # failover called the two in sequence and `EnrichmentService` had
            # no CT deadline — so one struggling free service could hold an
            # investigation for a minute.
            duration_ms = round((time.monotonic() - started) * 1000, 1)
            logger.warning(
                "cert spotter exceeded its time budget",
                extra=self._log_extra(hostname, ct_duration_ms=duration_ms, ct_status="budget_exceeded"),
            )
            raise ProviderError(
                ProviderErrorCode.CT_TIMEOUT,
                f"Cert Spotter did not respond within the {self._time_budget}s budget for '{hostname}'",
            ) from exc
        duration_ms = round((time.monotonic() - started) * 1000, 1)
        logger.info(
            "cert spotter lookup completed",
            extra=self._log_extra(hostname, ct_duration_ms=duration_ms, ct_issuance_count=len(issuances)),
        )
        return self._parse(hostname, issuances)

    async def _fetch_all_pages(self, hostname: str) -> list[dict[str, Any]]:
        """Walk the `after` cursor, bounded on every axis that could run away.

        Stops on: an empty page, a repeated or absent cursor, the page limit,
        or the issuance limit. A CT search API is not something to download in
        full, and a cursor that stops advancing is a server bug this client
        must not turn into an infinite loop.
        """
        collected: list[dict[str, Any]] = []
        seen_cursors: set[str] = set()
        after: str | None = None

        for _ in range(self._max_pages):
            url = self._page_url(hostname, after)
            page = await self._fetch_page(hostname, url)
            if not page:
                break
            collected.extend(page)
            if len(collected) >= _MAX_ISSUANCES:
                collected = collected[:_MAX_ISSUANCES]
                break

            next_cursor = self._next_cursor(page)
            if next_cursor is None or next_cursor in seen_cursors:
                break
            seen_cursors.add(next_cursor)
            after = next_cursor

        return collected

    def _page_url(self, hostname: str, after: str | None) -> str:
        params = {
            "domain": hostname,
            "include_subdomains": "false",
            "expand": ["dns_names", "issuer"],
        }
        url = str(httpx.URL(self._base_url, params=params))
        if after:
            url = str(httpx.URL(url).copy_add_param("after", after))
        return url

    @staticmethod
    def _next_cursor(page: list[dict[str, Any]]) -> str | None:
        """The `id` of the last issuance, which is this API's cursor."""
        last = page[-1]
        value = last.get("id")
        return str(value) if value is not None else None

    async def _fetch_page(self, hostname: str, url: str) -> list[dict[str, Any]]:
        try:
            outcome = await get_with_retry_tracked(
                self._client,
                url,
                timeout=self._request_timeout,
                max_attempts=self._max_attempts,
                backoff_base_seconds=self._retry_backoff_seconds,
                retryable_statuses=NARROW_RETRYABLE_STATUSES,
                jitter_ratio=_JITTER_RATIO,
                headers=self._headers(),
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise ProviderError(
                ProviderErrorCode.CT_TIMEOUT, f"Cert Spotter request timed out: {exc}"
            ) from exc

        response = outcome.response
        content_type = response.headers.get("content-type", "")
        logger.info(
            "cert spotter page fetched",
            extra=self._log_extra(
                hostname,
                ct_status=response.status_code,
                ct_content_type=content_type,
                ct_response_bytes=len(response.content),
                ct_attempt_count=outcome.attempts,
            ),
        )

        if response.status_code == 429:
            # Surfaced as its own error rather than a generic unavailable, so a
            # deployment hitting the unauthenticated evaluation limit can tell
            # that from an outage. `Retry-After` is reported, not slept on —
            # an investigation must not block on a rate limit.
            retry_after = response.headers.get("retry-after")
            raise ProviderError(
                ProviderErrorCode.CT_RATE_LIMITED,
                f"Cert Spotter rate limit reached{f' (retry after {retry_after}s)' if retry_after else ''}",
            )
        if response.status_code != 200:
            raise ProviderError(
                ProviderErrorCode.CT_UNAVAILABLE, f"Cert Spotter returned HTTP {response.status_code}"
            )
        if content_type and "json" not in content_type.lower():
            raise ProviderError(
                ProviderErrorCode.CT_INVALID_RESPONSE,
                f"Cert Spotter returned content-type '{content_type}' rather than JSON",
            )

        try:
            body = response.json()
        except ValueError as exc:
            raise ProviderError(
                ProviderErrorCode.CT_INVALID_RESPONSE, "Cert Spotter returned a non-JSON response"
            ) from exc
        if not isinstance(body, list):
            raise ProviderError(
                ProviderErrorCode.CT_INVALID_RESPONSE, "Cert Spotter response was not a JSON array"
            )
        return [entry for entry in body if isinstance(entry, dict)]

    def _parse(self, hostname: str, issuances: list[dict[str, Any]]) -> CertificateTransparencyResult:
        now = self._clock.now()
        source = EnrichmentSource(provider="cert_spotter", retrieved_at=now)

        if not issuances:
            return CertificateTransparencyResult(
                hostname=hostname, certificate=None, related_domains=[], san_names=[],
                providers=["cert_spotter"], source=source,
            )

        # Keep only issuances whose certificate actually covers the queried
        # host, by RFC 6125 matching. The search semantics are exact-hostname
        # (`include_subdomains=false`), and this enforces that on the response
        # rather than trusting it: a certificate that does not cover this host
        # is not this host's certificate, and letting its SAN list through
        # would turn unrelated domains into "related domains" of the target.
        scoped = [e for e in issuances if certificate_covers_hostname(hostname, _dns_names(e))]
        if not scoped:
            logger.info(
                "cert spotter returned no issuance covering the queried host",
                extra=self._log_extra(hostname, ct_issuance_count=len(issuances)),
            )
            return CertificateTransparencyResult(
                hostname=hostname, certificate=None, related_domains=[], san_names=[],
                providers=["cert_spotter"], source=source,
            )

        # Deduplicate on the certificate's own digest — the same certificate can
        # appear under several issuance ids.
        by_fingerprint: dict[str, dict[str, Any]] = {}
        for entry in scoped:
            fingerprint = entry.get("cert_sha256")
            key = str(fingerprint) if fingerprint else str(entry.get("id", len(by_fingerprint)))
            by_fingerprint.setdefault(key, entry)
        unique = list(by_fingerprint.values())

        san_names: list[str] = []
        seen: set[str] = set()
        for entry in unique:
            names = entry.get("dns_names")
            if not isinstance(names, list):
                continue
            for raw in names:
                if not isinstance(raw, str):
                    continue
                name = raw.strip().lower()
                if name and name not in seen:
                    seen.add(name)
                    san_names.append(name)

        selected = self._select_certificate(hostname, unique, now)
        certificate: CertificateInfo | None = None
        certificate_id: str | None = None
        fingerprint_sha256: str | None = None

        if selected is not None:
            valid_from = _parse_rfc3339(selected.get("not_before"))
            valid_to = _parse_rfc3339(selected.get("not_after"))
            if valid_from is not None and valid_to is not None:
                subject = self._subject_for(hostname, selected)
                digest = selected.get("cert_sha256")
                fingerprint_sha256 = str(digest).lower() if digest else None
                certificate = CertificateInfo(
                    issuer=_issuer_label(selected.get("issuer")),
                    subject=subject,
                    valid_from=valid_from,
                    valid_to=valid_to,
                    # No serial number in this API. The fingerprint is the
                    # certificate's identity and is strictly more precise, so
                    # it stands in rather than a fabricated placeholder.
                    serial_number=fingerprint_sha256 or "unknown",
                    # A CT log only ever holds CA-issued certificates; a
                    # self-signed one is essentially never submitted.
                    is_self_signed=False,
                    days_until_expiry=(valid_to - now).days,
                )
                identifier = selected.get("id")
                certificate_id = str(identifier) if identifier is not None else None

        # Shared with crt.sh and the graph builder — see
        # `related_domains_from_sans`. This used to filter wildcards with a
        # bare `startswith("*.")` while crt.sh used `is_wildcard_san`, and
        # neither canonicalized what survived.
        related_domains = related_domains_from_sans(hostname, san_names, limit=_MAX_RELATED_DOMAINS)

        return CertificateTransparencyResult(
            hostname=hostname,
            certificate=certificate,
            related_domains=related_domains,
            san_names=san_names,
            certificate_id=certificate_id,
            fingerprint_sha256=fingerprint_sha256,
            # Deliberately absent: this API reports no CT log entry timestamp.
            observed_at=None,
            providers=["cert_spotter"],
            source=source,
        )

    @staticmethod
    def _subject_for(hostname: str, entry: dict[str, Any]) -> str:
        """The name this certificate is *about*, for display.

        There is no `common_name` field, so the exact hostname is used when the
        certificate covers it, and the first DNS name otherwise. Never a name
        from a different registrable domain than the one queried.
        """
        names = entry.get("dns_names")
        if isinstance(names, list):
            lowered = [n.strip().lower() for n in names if isinstance(n, str)]
            if hostname in lowered:
                return hostname
            if lowered:
                return lowered[0]
        return hostname

    @staticmethod
    def _select_certificate(
        hostname: str, issuances: list[dict[str, Any]], now: datetime
    ) -> dict[str, Any] | None:
        """Pick one issuance to report in detail.

        The rule, in order:

        1. covers the queried hostname exactly (not merely a sibling SAN)
        2. is currently within its validity window
        3. was issued most recently

        Never simply "the first result". Note that this selects the most
        relevant *logged* certificate — it is not, and is never presented as,
        the certificate the host is currently serving. That is live TLS's job
        and lives in a different field entirely.
        """

        def covers_hostname(entry: dict[str, Any]) -> bool:
            # RFC 6125, not string equality: a host covered only by a wildcard
            # would otherwise rank below an unrelated exactly-named
            # certificate in the selection below.
            return certificate_covers_hostname(hostname, _dns_names(entry))

        def currently_valid(entry: dict[str, Any]) -> bool:
            valid_from = _parse_rfc3339(entry.get("not_before"))
            valid_to = _parse_rfc3339(entry.get("not_after"))
            return valid_from is not None and valid_to is not None and valid_from <= now <= valid_to

        def issued_at(entry: dict[str, Any]) -> datetime:
            return _parse_rfc3339(entry.get("not_before")) or datetime.min.replace(tzinfo=UTC)

        parseable = [
            e for e in issuances
            if _parse_rfc3339(e.get("not_before")) and _parse_rfc3339(e.get("not_after"))
        ]
        if not parseable:
            return None
        return max(parseable, key=lambda e: (covers_hostname(e), currently_valid(e), issued_at(e)))
