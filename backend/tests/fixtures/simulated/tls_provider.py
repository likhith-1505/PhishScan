"""MOCK DATA ONLY. Reads the coherent per-domain fixture — see `mocks/fixtures.py`.

Reports `provider="mock_tls"`, which `providers/source.py` registers in
`SIMULATED_PROVIDERS` — so every node and edge this backs is marked
`simulated` in the graph and can never be read as a certificate anyone
actually observed, however plausible it looks.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, timedelta

from tests.fixtures.simulated.ct_provider import mock_serial_number
from tests.fixtures.simulated.fixtures import resolve_fixture

from domain.infrastructure.models import CertificateInfo
from providers.source import EnrichmentSource
from providers.tls.interface import TlsCertificateProvider, TlsInspectionResult
from utils.clock import Clock, SystemClock


class MockTlsCertificateProvider(TlsCertificateProvider):
    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def inspect(self, hostname: str, ip_addresses: list[str]) -> TlsInspectionResult:
        fixture = resolve_fixture(hostname)
        cert = fixture.certificate
        now = self._clock.now().replace(tzinfo=UTC)
        issued_at = now - timedelta(days=cert.days_since_issued)
        expires_at = issued_at + timedelta(days=cert.validity_days)
        serial = mock_serial_number(cert)

        return TlsInspectionResult(
            hostname=hostname,
            certificate=CertificateInfo(
                issuer=cert.issuer,
                subject=cert.subject_common_name,
                valid_from=issued_at,
                valid_to=expires_at,
                serial_number=serial,
                is_self_signed=cert.is_self_signed,
                days_until_expiry=(expires_at - now).days,
            ),
            san_names=[name.lower() for name in cert.san_names],
            # Derived from the serial so it is stable per certificate and
            # distinct between certificates — the same property a real
            # fingerprint has, without pretending to be a real digest of a
            # certificate that was never encoded.
            fingerprint_sha256=hashlib.sha256(f"mock-fingerprint:{serial}".encode()).hexdigest(),
            negotiated_protocol="TLSv1.3",
            # The endpoint the handshake would have been made against: the
            # first address DNS actually returned for this investigation.
            peer_address=ip_addresses[0] if ip_addresses else None,
            source=EnrichmentSource(provider="mock_tls", retrieved_at=now),
        )
