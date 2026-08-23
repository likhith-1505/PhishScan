"""Structured provider-failure vocabulary.

Real providers raise `ProviderError` (never a bare `Exception`) so that
`EnrichmentService._safe_call` can log *why* a lookup failed with a stable,
grep-able `error_code`, instead of an opaque stack trace summary.

This is deliberately separate from `domain.errors.PhishScanError`: a
provider error is an internal signal consumed by the enrichment layer, not
something the API maps to an HTTP response — by the time it would reach the
API boundary, `EnrichmentService` has already turned it into a `None` field
on `EnrichmentResult`. See that module for the (uniform, fail-open) policy
every provider is currently subject to.
"""

from __future__ import annotations

from enum import StrEnum


class ProviderErrorCode(StrEnum):
    DNS_TIMEOUT = "dns_timeout"
    DNS_RESOLUTION_FAILED = "dns_resolution_failed"

    RDAP_TIMEOUT = "rdap_timeout"
    RDAP_NOT_FOUND = "rdap_not_found"
    RDAP_UNAVAILABLE = "rdap_unavailable"
    RDAP_TLD_NOT_SUPPORTED = "rdap_tld_not_supported"
    """No RDAP service is registered for this TLD in IANA's bootstrap registry.

    Distinct from RDAP_UNAVAILABLE because it is permanent, not transient:
    `.de` and `.io` publish no RDAP service at all, so retrying will never
    help. Reporting them as "unavailable" implied an outage."""

    RDAP_INVALID_RESPONSE = "rdap_invalid_response"

    CT_TIMEOUT = "ct_timeout"
    CT_RATE_LIMITED = "ct_rate_limited"
    """The CT search service refused the request for volume, not availability.
    Distinct from CT_UNAVAILABLE so an unauthenticated deployment hitting the
    evaluation quota can tell that from the service being down."""

    CT_UNAVAILABLE = "ct_unavailable"
    CT_INVALID_RESPONSE = "ct_invalid_response"

    ASN_TIMEOUT = "asn_timeout"
    ASN_LOOKUP_FAILED = "asn_lookup_failed"
    ASN_NO_DATA = "asn_no_data"
    """The registry answered and holds no origin for this address — a finding
    about the address, not about us. Kept distinct from `ASN_LOOKUP_FAILED`
    (we never got an answer) and from `ASN_NOT_APPLICABLE` (we did not ask)."""
    ASN_NOT_APPLICABLE = "asn_not_applicable"
    """The address is not globally routable, so no ASN can announce it and no
    lookup was attempted."""
    ASN_INVALID_RESPONSE = "asn_invalid_response"
    """The provider answered with something that is not a parseable origin
    record — no valid AS number in it."""

    TLS_TIMEOUT = "tls_timeout"
    TLS_CONNECTION_FAILED = "tls_connection_failed"
    TLS_NO_CERTIFICATE = "tls_no_certificate"
    TLS_INVALID_CERTIFICATE = "tls_invalid_certificate"
    TLS_NO_PUBLIC_ADDRESS = "tls_no_public_address"
    """No address DNS returned for the target was globally routable, so
    there was nothing this service is permitted to connect to. A refusal,
    not a network failure — see `providers/net_guard.py`."""

    TLS_NO_ADDRESSES = "tls_no_addresses"
    """DNS returned no addresses at all, so there was nothing to inspect."""


class ProviderError(Exception):
    """Raised by a real provider when a lookup cannot be completed.

    `code` is the stable, machine-readable reason; `message` is a short
    human-readable detail safe to log (never raw response bodies or
    anything that could contain secrets).
    """

    def __init__(self, code: ProviderErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"
