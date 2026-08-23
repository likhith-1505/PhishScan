"""Fallback semantics between the two certificate transparency providers.

Every case in the table in `providers/ct/failover.py` is exercised here,
including the two that must never be conflated: `unavailable` (we could not
reach the logs) and `no_data` (the logs hold nothing for this domain).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from domain.infrastructure.models import CertificateInfo
from providers.ct.failover import FailoverCertificateTransparencyProvider
from providers.ct.interface import (
    CertificateTransparencyProvider,
    CertificateTransparencyResult,
    CertificateTransparencyStatus,
)
from providers.errors import ProviderError, ProviderErrorCode
from providers.source import EnrichmentSource

_NOW = datetime(2026, 8, 1, tzinfo=UTC)


def _certificate(issuer: str) -> CertificateInfo:
    return CertificateInfo(
        issuer=issuer,
        subject="example.com",
        valid_from=_NOW - timedelta(days=30),
        valid_to=_NOW + timedelta(days=60),
        serial_number="01",
        is_self_signed=False,
        days_until_expiry=60,
    )


class _Stub(CertificateTransparencyProvider):
    """A CT provider that does exactly one thing, and records being called."""

    def __init__(self, name: str, *, certificate: str | None = None,
                 error: ProviderErrorCode | None = None, fingerprint: str | None = None) -> None:
        self.name = name
        self.calls = 0
        self._certificate = certificate
        self._error = error
        self._fingerprint = fingerprint

    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        self.calls += 1
        if self._error is not None:
            raise ProviderError(self._error, f"{self.name} failed")
        return CertificateTransparencyResult(
            hostname=hostname,
            certificate=_certificate(self._certificate) if self._certificate else None,
            san_names=[hostname] if self._certificate else [],
            fingerprint_sha256=self._fingerprint,
            providers=[self.name],
            source=EnrichmentSource(provider=self.name, retrieved_at=_NOW),
        )


def _failover(primary: _Stub, secondary: _Stub) -> FailoverCertificateTransparencyProvider:
    return FailoverCertificateTransparencyProvider(
        primary, secondary, primary_name=primary.name, secondary_name=secondary.name
    )


class TestCaseAPrimarySucceeds:
    async def test_the_secondary_is_not_called_when_the_primary_finds_a_certificate(self) -> None:
        """It is a third-party service; there is nothing to gain from a second
        request for evidence already in hand."""
        primary = _Stub("crt_sh", certificate="CN=Primary CA")
        secondary = _Stub("cert_spotter", certificate="CN=Secondary CA")

        result = await _failover(primary, secondary).lookup("example.com")

        assert primary.calls == 1
        assert secondary.calls == 0
        assert result.certificate is not None and result.certificate.issuer == "CN=Primary CA"
        assert result.status is CertificateTransparencyStatus.AVAILABLE
        assert result.source is not None and result.source.provider == "crt_sh"


class TestCasesBtoCPrimaryFails:
    @pytest.mark.parametrize(
        "error",
        [
            ProviderErrorCode.CT_TIMEOUT,
            ProviderErrorCode.CT_UNAVAILABLE,
            ProviderErrorCode.CT_INVALID_RESPONSE,
            ProviderErrorCode.CT_RATE_LIMITED,
        ],
    )
    async def test_every_primary_failure_mode_falls_through(self, error: ProviderErrorCode) -> None:
        primary = _Stub("crt_sh", error=error)
        secondary = _Stub("cert_spotter", certificate="CN=Secondary CA")

        result = await _failover(primary, secondary).lookup("example.com")

        assert secondary.calls == 1
        assert result.certificate is not None and result.certificate.issuer == "CN=Secondary CA"
        assert result.status is CertificateTransparencyStatus.AVAILABLE
        assert result.source is not None and result.source.provider == "cert_spotter"

    async def test_the_failed_primary_is_recorded_in_the_attempts(self) -> None:
        primary = _Stub("crt_sh", error=ProviderErrorCode.CT_UNAVAILABLE)
        secondary = _Stub("cert_spotter", certificate="CN=Secondary CA")

        result = await _failover(primary, secondary).lookup("example.com")

        assert [a.provider for a in result.attempts] == ["crt_sh", "cert_spotter"]
        assert result.attempts[0].status is CertificateTransparencyStatus.UNAVAILABLE
        assert result.attempts[0].error_code == ProviderErrorCode.CT_UNAVAILABLE
        assert result.attempts[1].status is CertificateTransparencyStatus.AVAILABLE


class TestCaseDPrimaryEmpty:
    async def test_an_empty_primary_still_queries_the_secondary(self) -> None:
        """Documented decision: the two services index overlapping but
        different sets of CT logs, so an empty result from one is weak
        evidence that no certificate exists."""
        primary = _Stub("crt_sh", certificate=None)
        secondary = _Stub("cert_spotter", certificate="CN=Secondary CA")

        result = await _failover(primary, secondary).lookup("example.com")

        assert primary.calls == 1
        assert secondary.calls == 1
        assert result.certificate is not None and result.certificate.issuer == "CN=Secondary CA"


class TestCaseFBothFail:
    async def test_both_failing_is_unavailable_and_raises(self) -> None:
        primary = _Stub("crt_sh", error=ProviderErrorCode.CT_UNAVAILABLE)
        secondary = _Stub("cert_spotter", error=ProviderErrorCode.CT_TIMEOUT)

        with pytest.raises(ProviderError) as exc_info:
            await _failover(primary, secondary).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_UNAVAILABLE

    async def test_no_certificate_is_manufactured_when_both_fail(self) -> None:
        primary = _Stub("crt_sh", error=ProviderErrorCode.CT_UNAVAILABLE)
        secondary = _Stub("cert_spotter", error=ProviderErrorCode.CT_UNAVAILABLE)

        with pytest.raises(ProviderError):
            await _failover(primary, secondary).lookup("example.com")
        assert primary.calls == 1 and secondary.calls == 1


class TestCaseGBothEmpty:
    async def test_both_empty_is_no_data_not_unavailable(self) -> None:
        """The distinction that must never be collapsed: "the logs hold nothing
        for this domain" is a finding about the domain."""
        primary = _Stub("crt_sh", certificate=None)
        secondary = _Stub("cert_spotter", certificate=None)

        result = await _failover(primary, secondary).lookup("example.com")

        assert result.status is CertificateTransparencyStatus.NO_DATA
        assert result.certificate is None
        assert [a.status for a in result.attempts] == [
            CertificateTransparencyStatus.NO_DATA,
            CertificateTransparencyStatus.NO_DATA,
        ]

    async def test_one_failing_and_one_empty_is_no_data(self) -> None:
        """One provider genuinely searched and found nothing, which is a real
        answer even though the other could not be reached."""
        primary = _Stub("crt_sh", error=ProviderErrorCode.CT_UNAVAILABLE)
        secondary = _Stub("cert_spotter", certificate=None)

        result = await _failover(primary, secondary).lookup("example.com")

        assert result.status is CertificateTransparencyStatus.NO_DATA
        assert result.certificate is None


class TestProvenanceNamesTheAnsweringService:
    """`providers` always names exactly the service whose data this is.

    The secondary is only queried when the primary produced no certificate, so
    the two never hold one simultaneously — see the module docstring on why
    there is deliberately no merge step.
    """

    async def test_a_primary_answer_names_only_the_primary(self) -> None:
        result = await _failover(
            _Stub("crt_sh", certificate="CN=Primary CA"), _Stub("cert_spotter", certificate="CN=Secondary CA")
        ).lookup("example.com")
        assert result.providers == ["crt_sh"]
        assert result.source is not None and result.source.provider == "crt_sh"

    async def test_a_secondary_answer_names_only_the_secondary(self) -> None:
        result = await _failover(
            _Stub("crt_sh", error=ProviderErrorCode.CT_UNAVAILABLE),
            _Stub("cert_spotter", certificate="CN=Secondary CA"),
        ).lookup("example.com")
        assert result.providers == ["cert_spotter"]
        assert result.source is not None and result.source.provider == "cert_spotter"

    async def test_provenance_never_names_the_composite_wrapper(self) -> None:
        """The failover provider is plumbing. Evidence must be attributed to
        the service that produced it, not to the thing that chose it."""
        for primary, secondary in (
            (_Stub("crt_sh", certificate="CN=A"), _Stub("cert_spotter", certificate="CN=B")),
            (_Stub("crt_sh", error=ProviderErrorCode.CT_TIMEOUT), _Stub("cert_spotter", certificate="CN=B")),
        ):
            result = await _failover(primary, secondary).lookup("example.com")
            assert result.source is not None
            assert result.source.provider in {"crt_sh", "cert_spotter"}
            assert "failover" not in result.source.provider
