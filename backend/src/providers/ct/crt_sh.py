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
briefly unavailable. Every request goes through `providers.http.get_with_retry`
for bounded retry/backoff, and a failure here is always non-fatal to the
investigation as a whole (see `services/enrichment/service.py`).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from domain.infrastructure.models import CertificateInfo
from providers.ct.interface import CertificateTransparencyProvider, CertificateTransparencyResult
from providers.errors import ProviderError, ProviderErrorCode
from providers.http import get_with_retry
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock

CRT_SH_BASE_URL = "https://crt.sh/"

# crt.sh can return thousands of historical log entries for a long-lived
# domain; only the most recent ones are relevant to "what does this domain's
# infrastructure look like right now".
_MAX_ENTRIES_CONSIDERED = 50
_MAX_RELATED_DOMAINS = 25


def _parse_crt_sh_datetime(value: str | None) -> datetime | None:
    """crt.sh timestamps look like "2023-01-01T00:00:00" — naive, always UTC."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _entry_sort_key(entry: dict[str, Any]) -> str:
    return str(entry.get("entry_timestamp") or entry.get("not_before") or "")


class RealCertificateTransparencyProvider(CertificateTransparencyProvider):
    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
        base_url: str = CRT_SH_BASE_URL,
        clock: Clock | None = None,
        retry_backoff_seconds: float = 0.5,
    ) -> None:
        self._client = http_client or httpx.AsyncClient()
        self._owns_client = http_client is None
        self._timeout = timeout
        self._base_url = base_url
        self._clock = clock or SystemClock()
        self._retry_backoff_seconds = retry_backoff_seconds

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        url = f"{self._base_url.rstrip('/')}/?q={quote(hostname)}&output=json"
        try:
            response = await get_with_retry(
                self._client, url, timeout=self._timeout, backoff_base_seconds=self._retry_backoff_seconds
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise ProviderError(ProviderErrorCode.CT_TIMEOUT, f"crt.sh request timed out: {exc}") from exc

        if response.status_code == 404:
            # crt.sh's convention for "no certificates found" on some query shapes.
            return CertificateTransparencyResult(
                hostname=hostname,
                certificate=None,
                related_domains=[],
                san_names=[],
                source=EnrichmentSource(provider="crt_sh", retrieved_at=self._clock.now()),
            )
        if response.status_code != 200:
            raise ProviderError(ProviderErrorCode.CT_UNAVAILABLE, f"crt.sh returned HTTP {response.status_code}")

        try:
            records = response.json()
        except ValueError as exc:
            raise ProviderError(ProviderErrorCode.CT_INVALID_RESPONSE, "crt.sh returned a non-JSON response") from exc
        if not isinstance(records, list):
            raise ProviderError(ProviderErrorCode.CT_INVALID_RESPONSE, "crt.sh response was not a JSON array")

        return self._parse(hostname, records)

    def _parse(self, hostname: str, raw_entries: list[Any]) -> CertificateTransparencyResult:
        now = self._clock.now()
        entries = [e for e in raw_entries if isinstance(e, dict)]
        source = EnrichmentSource(provider="crt_sh", retrieved_at=now)

        if not entries:
            return CertificateTransparencyResult(
                hostname=hostname, certificate=None, related_domains=[], san_names=[], source=source
            )

        entries.sort(key=_entry_sort_key, reverse=True)
        considered = entries[:_MAX_ENTRIES_CONSIDERED]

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

        # Prefer a certificate that hasn't expired yet; fall back to the
        # most recent entry overall if every logged certificate has expired.
        candidates = considered
        not_expired = [e for e in candidates if (nb := _parse_crt_sh_datetime(e.get("not_after"))) and nb > now]
        ordered_candidates = not_expired or candidates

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

        hostname_variants = {hostname, f"www.{hostname}", hostname.removeprefix("www.")}
        related_domains = [name for name in san_names if name not in hostname_variants][:_MAX_RELATED_DOMAINS]

        return CertificateTransparencyResult(
            hostname=hostname,
            certificate=certificate,
            related_domains=related_domains,
            san_names=san_names,
            certificate_id=certificate_id,
            observed_at=observed_at,
            source=source,
        )
