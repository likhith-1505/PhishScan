"""MOCK DATA ONLY. Reads the coherent per-domain fixture — see `mocks/fixtures.py`."""

from __future__ import annotations

import hashlib
from datetime import UTC, timedelta

from tests.fixtures.simulated.fixtures import CertificateFixture, resolve_fixture

from domain.infrastructure.models import CertificateInfo
from providers.ct.interface import CertificateTransparencyProvider, CertificateTransparencyResult
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock


def mock_serial_number(fixture: CertificateFixture) -> str:
    """A stable, certificate-shaped serial derived from the certificate's own
    identity — so the same fixture certificate always carries the same serial
    wherever it surfaces, and two different certificates never share one."""
    digest = hashlib.sha256(
        f"{fixture.issuer}|{fixture.subject_common_name}|{fixture.days_since_issued}".encode()
    ).hexdigest()
    return digest[:32].upper()


class MockCertificateTransparencyProvider(CertificateTransparencyProvider):
    """Deterministic, fabricated CT log data — no network access.

    Reports the fixture's `ct_certificate`, which is deliberately *not*
    always the same as its live one: a domain that has rotated CAs, or that
    serves a self-signed certificate (never logged at all), genuinely has a
    CT history that disagrees with what it is serving. Collapsing the two is
    the defect the graph's PRESENTS_CERT/OBSERVED_IN_CT split exists to
    prevent, so the fixtures have to be able to exercise it.
    """

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        fixture = resolve_fixture(hostname)
        cert = fixture.ct_certificate
        now = self._clock.now().replace(tzinfo=UTC)
        issued_at = now - timedelta(days=cert.days_since_issued)
        expires_at = issued_at + timedelta(days=cert.validity_days)

        san_names = [name.lower() for name in cert.san_names]
        related = [name for name in san_names if name != hostname and not name.startswith("*.")]

        return CertificateTransparencyResult(
            hostname=hostname,
            certificate=CertificateInfo(
                issuer=cert.issuer,
                subject=cert.subject_common_name,
                valid_from=issued_at,
                valid_to=expires_at,
                serial_number=mock_serial_number(cert),
                # A CT log only ever contains CA-issued certificates — a
                # self-signed one is essentially never submitted. The fixture
                # reflects that by giving self-signed domains an unrelated
                # earlier CA issuance rather than logging the self-signed
                # certificate itself.
                is_self_signed=False,
                days_until_expiry=(expires_at - now).days,
            ),
            related_domains=related,
            san_names=san_names,
            certificate_id=f"mock-ct:{mock_serial_number(cert)[:12].lower()}",
            observed_at=issued_at,
            source=EnrichmentSource(provider="mock_ct", retrieved_at=now),
        )
