"""MOCK DATA ONLY. See `mocks/profile.py` for the fabrication rules."""

from __future__ import annotations

from datetime import UTC, timedelta

from domain.infrastructure.models import CertificateInfo
from mocks.profile import build_domain_profile
from providers.ct.interface import CertificateTransparencyProvider, CertificateTransparencyResult
from providers.source import EnrichmentSource
from utils.clock import Clock, SystemClock

_SIBLING_SUFFIXES = ("secure", "verify", "portal", "id", "support")


class MockCertificateTransparencyProvider(CertificateTransparencyProvider):
    """Deterministic, fabricated certificate transparency data — no network access."""

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        profile = build_domain_profile(hostname)
        now = self._clock.now().replace(tzinfo=UTC)

        certificate = CertificateInfo(
            issuer="Self-signed" if profile.is_self_signed else "Let's Encrypt Authority X3",
            subject=hostname,
            valid_from=now - timedelta(days=74),
            valid_to=now + timedelta(days=4 if profile.is_self_signed else 74),
            serial_number=f"{profile.seed:012x}".upper(),
            is_self_signed=profile.is_self_signed,
            days_until_expiry=4 if profile.is_self_signed else 74,
        )

        related_domains: list[str] = []
        if profile.has_brand_lookalike or profile.uses_free_tld:
            base = hostname.split(".")[0]
            tld = "xyz" if profile.uses_free_tld else "com"
            sibling_count = 2 + (profile.seed % 3)
            related_domains = [f"{base}-{_SIBLING_SUFFIXES[i % len(_SIBLING_SUFFIXES)]}.{tld}" for i in range(sibling_count)]

        return CertificateTransparencyResult(
            hostname=hostname,
            certificate=certificate,
            related_domains=related_domains,
            san_names=[hostname, *related_domains],
            certificate_id=f"mock:{profile.seed:x}",
            observed_at=now - timedelta(days=1),
            source=EnrichmentSource(provider="mock_ct", retrieved_at=now),
        )
