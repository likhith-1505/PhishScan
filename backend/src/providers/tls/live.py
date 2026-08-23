"""Real live-TLS inspection — the certificate the target is serving right now.

This is the only component in PhishScan that opens a socket to a target's
own infrastructure, so it carries the security burden for that decision:

- It never resolves anything. It connects to an address the DNS provider
  already returned for this investigation, and every one of those addresses
  must pass `net_guard.is_public_address` first. Re-resolving here would
  reintroduce the DNS-rebinding window that checking the address closes.
- Port 443 only, no redirects, no request bytes ever written. The handshake
  completes, the leaf certificate is read, the connection is closed. There
  is no code path here that can be steered into fetching a URL.
- Certificate verification is deliberately OFF (`CERT_NONE`). A phishing
  investigation must be able to *see* an expired, self-signed, or
  hostname-mismatched certificate — refusing the handshake would discard
  the single most interesting observation. Verification's conclusions are
  recomputed from the parsed certificate instead (`is_self_signed`,
  `days_until_expiry`), so nothing is trusted merely because it was served.

Failure is always reported as failure. If the handshake does not happen, or
happens without yielding a certificate, this raises `ProviderError` and the
investigation records live TLS as unavailable — it never falls back to a
certificate-transparency entry, which is a record of the past and not
evidence of what is being served.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import ssl
from datetime import UTC

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

from domain.infrastructure.models import CertificateInfo
from providers.errors import ProviderError, ProviderErrorCode
from providers.net_guard import public_addresses
from providers.source import EnrichmentSource
from providers.tls.hostname_match import certificate_covers_hostname
from providers.tls.interface import (
    CertificateValidity,
    TlsCertificateProvider,
    TlsInspectionResult,
)
from utils.clock import Clock, SystemClock

logger = logging.getLogger("phishscan.providers.tls")

TLS_PORT = 443


def _build_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # See the module docstring: we are inspecting the certificate, not
    # trusting it. Both flags must be cleared, and `check_hostname` must be
    # cleared first — assigning `verify_mode` while it is set raises.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _format_name(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    attributes = name.get_attributes_for_oid(oid)
    if not attributes:
        return None
    value = attributes[0].value
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)


def _issuer_label(certificate: x509.Certificate) -> str:
    """A human-readable issuer, preferring the CN and naming the organization.

    Both halves matter and neither is reliably present on its own: "WE1" (a
    Google Trust Services CN) is meaningless without the organization, and
    some CAs carry only an O. Rendered the way crt.sh renders an issuer, so
    a live issuer and a CT issuer are visually comparable.
    """
    common_name = _format_name(certificate.issuer, NameOID.COMMON_NAME)
    organization = _format_name(certificate.issuer, NameOID.ORGANIZATION_NAME)
    if common_name and organization:
        return f"{common_name} ({organization})"
    return common_name or organization or certificate.issuer.rfc4514_string()


def _subject_label(certificate: x509.Certificate) -> str:
    """The certificate's own subject, never the hostname we were looking for.

    This used to fall back to the investigated hostname when the subject
    carried no common name — which is increasingly ordinary, since RFC 6125
    made SAN authoritative and many CAs now omit the subject CN entirely. The
    UI then displayed the target's name as the certificate's subject, a field
    assembled from something other than the certificate.

    The fallbacks are, in order: the subject's common name, the subject's full
    RFC 4514 string, and the first DNS SAN. All three come from the
    certificate.
    """
    common_name = _format_name(certificate.subject, NameOID.COMMON_NAME)
    if common_name:
        return common_name
    rfc4514 = certificate.subject.rfc4514_string()
    if rfc4514:
        return rfc4514
    sans = _san_names(certificate)
    return sans[0] if sans else "(no subject)"


def _san_names(certificate: x509.Certificate) -> list[str]:
    try:
        extension = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    except x509.ExtensionNotFound:
        return []
    san = extension.value
    assert isinstance(san, x509.SubjectAlternativeName)
    seen: set[str] = set()
    unique: list[str] = []
    for name in san.get_values_for_type(x509.DNSName):
        lowered = name.lower()
        if lowered not in seen:
            seen.add(lowered)
            unique.append(lowered)
    return unique


class RealTlsCertificateProvider(TlsCertificateProvider):
    def __init__(self, *, timeout: float = 5.0, clock: Clock | None = None) -> None:
        self._timeout = timeout
        self._clock = clock or SystemClock()

    async def inspect(self, hostname: str, ip_addresses: list[str]) -> TlsInspectionResult:
        if not ip_addresses:
            raise ProviderError(
                ProviderErrorCode.TLS_NO_ADDRESSES, f"no resolved address to inspect for '{hostname}'"
            )
        allowed = public_addresses(ip_addresses)
        if not allowed:
            # Every resolved address was loopback/private/link-local. Refusing
            # is the correct outcome, and it is recorded as its own error code
            # rather than a generic connection failure so it is visible in
            # diagnostics as a policy decision.
            logger.warning(
                "refusing live TLS inspection: no public address",
                extra={"hostname": hostname, "error_code": ProviderErrorCode.TLS_NO_PUBLIC_ADDRESS},
            )
            raise ProviderError(
                ProviderErrorCode.TLS_NO_PUBLIC_ADDRESS,
                f"'{hostname}' resolves only to non-public addresses",
            )

        last_error: ProviderError | None = None
        for address in allowed:
            try:
                return await self._inspect_address(hostname, address)
            except ProviderError as exc:
                last_error = exc
                logger.info(
                    "live TLS inspection failed for address, trying next",
                    extra={"hostname": hostname, "peer_address": address, "error_code": exc.code},
                )
        assert last_error is not None
        raise last_error

    async def _inspect_address(self, hostname: str, address: str) -> TlsInspectionResult:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=address,
                    port=TLS_PORT,
                    ssl=_build_context(),
                    # SNI is the *hostname* even though we dialled the IP —
                    # that is the whole reason this is a per-hostname
                    # observation and not a per-IP one.
                    server_hostname=hostname,
                ),
                timeout=self._timeout,
            )
        except TimeoutError as exc:
            raise ProviderError(
                ProviderErrorCode.TLS_TIMEOUT, f"TLS handshake with '{hostname}' timed out"
            ) from exc
        except (OSError, ssl.SSLError) as exc:
            raise ProviderError(
                ProviderErrorCode.TLS_CONNECTION_FAILED, f"could not complete TLS handshake with '{hostname}': {exc}"
            ) from exc

        try:
            ssl_object = writer.get_extra_info("ssl_object")
            der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
            negotiated = ssl_object.version() if ssl_object is not None else None
        finally:
            writer.close()
            # A peer that drops the connection rather than completing a clean
            # shutdown has already given us the certificate; that is not a
            # reason to discard the observation.
            with contextlib.suppress(OSError, ssl.SSLError):
                await writer.wait_closed()
        del reader

        if not der:
            raise ProviderError(
                ProviderErrorCode.TLS_NO_CERTIFICATE, f"'{hostname}' completed a handshake without presenting a certificate"
            )

        try:
            certificate = x509.load_der_x509_certificate(der)
        except Exception as exc:
            raise ProviderError(
                ProviderErrorCode.TLS_INVALID_CERTIFICATE, f"'{hostname}' presented an unparseable certificate"
            ) from exc

        return self._to_result(hostname, address, certificate, der, negotiated)

    def _to_result(
        self,
        hostname: str,
        address: str,
        certificate: x509.Certificate,
        der: bytes,
        negotiated: str | None,
    ) -> TlsInspectionResult:
        # `cryptography` always hands back tz-aware UTC datetimes, but an
        # injected test clock may be naive; normalise before any arithmetic
        # so a fixed-clock test can't fail on tz-mismatch rather than on the
        # behaviour it is actually asserting.
        now = self._clock.now()
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        valid_from = certificate.not_valid_before_utc
        valid_to = certificate.not_valid_after_utc
        subject = _subject_label(certificate)
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        san_names = _san_names(certificate)

        if now < valid_from:
            validity = CertificateValidity.NOT_YET_VALID
        elif now > valid_to:
            validity = CertificateValidity.EXPIRED
        else:
            validity = CertificateValidity.CURRENTLY_VALID

        return TlsInspectionResult(
            hostname=hostname,
            certificate=CertificateInfo(
                issuer=_issuer_label(certificate),
                subject=subject,
                valid_from=valid_from,
                valid_to=valid_to,
                serial_number=f"{certificate.serial_number:X}",
                # Recomputed from the certificate itself rather than inferred
                # from whether a verification we deliberately disabled would
                # have passed. Self-issued is the observable property here;
                # proving self-*signed* would need signature verification,
                # and issuer == subject is the honest approximation of it.
                is_self_signed=certificate.issuer == certificate.subject,
                days_until_expiry=(valid_to - now).days,
            ),
            san_names=san_names,
            matches_hostname=certificate_covers_hostname(hostname, san_names),
            validity=validity,
            fingerprint_sha256=fingerprint,
            negotiated_protocol=negotiated,
            peer_address=address,
            source=EnrichmentSource(provider="live_tls", retrieved_at=now),
        )
