"""Real domain registration lookup via RDAP (RFC 7482/9083), not legacy WHOIS.

Rather than hard-coding one RDAP server, this follows the standards-based
bootstrap mechanism (RFC 7484): fetch IANA's published TLD -> RDAP-server
registry (`data.iana.org/rdap/dns.json`), find the base URL(s) registered
for the target's TLD, and query the domain there. The bootstrap file is
fetched once per process and cached in memory — it changes rarely and every
investigation querying it fresh would be wasteful and slow.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from providers.errors import ProviderError, ProviderErrorCode
from providers.http import get_with_retry
from providers.rdap.interface import RdapProvider, RdapRegistrationStatus, RdapResult
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock

logger = logging.getLogger("phishscan.providers.rdap")

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_ACCEPT_HEADER = {"Accept": "application/rdap+json"}


def _parse_rdap_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _entity_display_name(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for field in vcard[1]:
        if isinstance(field, list) and len(field) >= 4 and field[0] == "fn":
            name = field[3]
            return str(name) if name else None
    return None


def _find_entity_name(entities: Any, role: str) -> str | None:
    """Search an RDAP `entities` array (which can nest) for the first entity with `role`."""
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles") or []
        if role in roles:
            name = _entity_display_name(entity)
            if name:
                return name
        nested = _find_entity_name(entity.get("entities"), role)
        if nested:
            return nested
    return None


def _entity_iana_registrar_id(entity: dict[str, Any]) -> str | None:
    public_ids = entity.get("publicIds")
    if not isinstance(public_ids, list):
        return None
    for public_id in public_ids:
        if isinstance(public_id, dict) and public_id.get("type") == "IANA Registrar ID":
            identifier = public_id.get("identifier")
            return str(identifier) if identifier is not None else None
    return None


def _find_registrar_id(entities: Any) -> str | None:
    """Search for the registrar entity's IANA Registrar ID — a stable
    identifier, unlike the registrar's display name (see
    `canonical_registrar_identity`)."""
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles") or []
        if "registrar" in roles:
            registrar_id = _entity_iana_registrar_id(entity)
            if registrar_id:
                return registrar_id
        nested = _find_registrar_id(entity.get("entities"))
        if nested:
            return nested
    return None


def _event_date(events: Any, action: str) -> datetime | None:
    if not isinstance(events, list):
        return None
    for event in events:
        if isinstance(event, dict) and event.get("eventAction") == action:
            date = _parse_rdap_datetime(event.get("eventDate"))
            if date:
                return date
    return None


class RealRdapProvider(RdapProvider):
    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
        bootstrap_url: str = IANA_BOOTSTRAP_URL,
        clock: Clock | None = None,
        retry_backoff_seconds: float = 0.5,
    ) -> None:
        self._client = http_client or httpx.AsyncClient()
        self._owns_client = http_client is None
        self._timeout = timeout
        self._bootstrap_url = bootstrap_url
        self._retry_backoff_seconds = retry_backoff_seconds
        self._clock = clock or SystemClock()
        self._bootstrap_cache: dict[str, list[str]] | None = None
        self._bootstrap_lock = asyncio.Lock()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _bootstrap(self) -> dict[str, list[str]]:
        if self._bootstrap_cache is not None:
            return self._bootstrap_cache
        async with self._bootstrap_lock:
            if self._bootstrap_cache is not None:
                return self._bootstrap_cache
            try:
                response = await get_with_retry(
                    self._client, self._bootstrap_url, timeout=self._timeout, backoff_base_seconds=self._retry_backoff_seconds
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                raise ProviderError(ProviderErrorCode.RDAP_UNAVAILABLE, "IANA RDAP bootstrap registry unreachable") from exc
            if response.status_code != 200:
                raise ProviderError(
                    ProviderErrorCode.RDAP_UNAVAILABLE,
                    f"IANA RDAP bootstrap registry returned HTTP {response.status_code}",
                )
            try:
                data = response.json()
            except ValueError as exc:
                raise ProviderError(ProviderErrorCode.RDAP_INVALID_RESPONSE, "IANA bootstrap registry returned non-JSON") from exc

            mapping: dict[str, list[str]] = {}
            for entry in data.get("services", []):
                try:
                    tlds, urls = entry[0], entry[1]
                except (IndexError, TypeError, KeyError):
                    continue
                for tld in tlds:
                    mapping[str(tld).lower()] = list(urls)
            self._bootstrap_cache = mapping
            return mapping

    async def lookup(self, hostname: str) -> RdapResult:
        tld = hostname.rsplit(".", 1)[-1].lower() if "." in hostname else hostname.lower()
        mapping = await self._bootstrap()
        base_urls = mapping.get(tld)
        if not base_urls:
            # Permanent, not transient. Roughly a third of TLDs — `.de` and
            # `.io` among them — publish no RDAP service in IANA's registry at
            # all, and calling that "unavailable" implied an outage a retry
            # might clear.
            raise ProviderError(
                ProviderErrorCode.RDAP_TLD_NOT_SUPPORTED,
                f"no RDAP service is registered for TLD '.{tld}'",
            )

        last_error: ProviderError | None = None
        for base_url in base_urls:
            url = base_url.rstrip("/") + f"/domain/{hostname}"
            try:
                response = await get_with_retry(
                    self._client,
                    url,
                    timeout=self._timeout,
                    headers=_ACCEPT_HEADER,
                    backoff_base_seconds=self._retry_backoff_seconds,
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = ProviderError(ProviderErrorCode.RDAP_TIMEOUT, f"RDAP request to '{base_url}' timed out: {exc}")
                continue

            if response.status_code == 404:
                # The registry was reached and authoritatively reported no such
                # domain. That is a definitive observation about the domain —
                # an unregistered name is a real and interesting finding — not
                # a provider failure. It used to raise, so "this domain is not
                # registered" and "the registry is down" both surfaced as
                # "RDAP failed" with no evidence recorded either way.
                logger.info(
                    "rdap reports domain not registered",
                    extra={"hostname": hostname, "rdap_server": base_url},
                )
                return RdapResult(
                    hostname=hostname,
                    registration_status=RdapRegistrationStatus.NOT_REGISTERED,
                    registrar=None,
                    registered_on=None,
                    domain_age_days=None,
                    source=EnrichmentSource(provider="rdap", retrieved_at=self._clock.now()),
                )
            if response.status_code == 429 or response.status_code >= 500:
                last_error = ProviderError(
                    ProviderErrorCode.RDAP_UNAVAILABLE, f"RDAP server '{base_url}' returned HTTP {response.status_code}"
                )
                continue
            if response.status_code != 200:
                last_error = ProviderError(
                    ProviderErrorCode.RDAP_UNAVAILABLE, f"RDAP server '{base_url}' returned HTTP {response.status_code}"
                )
                continue

            try:
                data = response.json()
            except ValueError as exc:
                raise ProviderError(ProviderErrorCode.RDAP_INVALID_RESPONSE, f"RDAP server returned non-JSON: {exc}") from exc
            if not isinstance(data, dict):
                raise ProviderError(ProviderErrorCode.RDAP_INVALID_RESPONSE, "RDAP response was not a JSON object")

            return self._parse(hostname, data)

        raise last_error or ProviderError(ProviderErrorCode.RDAP_UNAVAILABLE, f"no reachable RDAP server for '.{tld}'")

    def _parse(self, hostname: str, data: dict[str, Any]) -> RdapResult:
        now = self._clock.now()
        registered_on = _event_date(data.get("events"), "registration")
        expires_on = _event_date(data.get("events"), "expiration")
        updated_on = _event_date(data.get("events"), "last changed") or _event_date(data.get("events"), "last update of RDAP database")

        domain_age_days: int | None = None
        if registered_on is not None:
            reference = registered_on if registered_on.tzinfo else registered_on.replace(tzinfo=UTC)
            domain_age_days = max((now.astimezone(UTC) - reference.astimezone(UTC)).days, 0)

        # `ldhName` is the A-label form, and is normalized the same way DNS
        # nameserver values are so RDAP and DNS cannot produce two identities
        # for one nameserver. Deduplicated because a registry may list the same
        # host twice in different cases or with a root dot.
        nameservers: list[str] = []
        seen_nameservers: set[str] = set()
        for entry in data.get("nameservers") or []:
            if not isinstance(entry, dict):
                continue
            raw = entry.get("ldhName")
            if not raw:
                continue
            normalized = str(raw).strip().rstrip(".").lower()
            if normalized and normalized not in seen_nameservers:
                seen_nameservers.add(normalized)
                nameservers.append(normalized)
        status = [str(s) for s in (data.get("status") or []) if s]

        return RdapResult(
            hostname=hostname,
            registrar=_find_entity_name(data.get("entities"), "registrar"),
            registered_on=registered_on,
            domain_age_days=domain_age_days,
            expires_on=expires_on,
            updated_on=updated_on,
            nameservers=nameservers,
            status=status,
            registrant_organization=_find_entity_name(data.get("entities"), "registrant"),
            registrar_id=_find_registrar_id(data.get("entities")),
            source=EnrichmentSource(provider="rdap", retrieved_at=now),
        )
