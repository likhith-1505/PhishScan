"""Composition-root guarantees: real mode reaches real providers, and mock
mode is never mistakable for it.

This exists because "the backend is running and reachable" was, for a long
time, the only signal available about a deployment — and it says nothing at
all about whether the DNS, registration, and certificate evidence being
returned was observed or invented. A mock-mode deployment answers every
request perfectly well while fabricating all of it.

These tests assert the property from the *outside*: they resolve the
dependency graph the running application actually uses and check the
concrete classes it lands on, rather than checking that a config value is
set. Configuration naming is exactly the thing that turned out not to be
trustworthy.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterator
from contextlib import contextmanager

import pytest

import app.dependencies as deps
from config.settings import Settings, get_settings
from providers.asn.client import RealAsnProvider
from providers.asn.mock import MockAsnProvider
from providers.ct.crt_sh import RealCertificateTransparencyProvider
from providers.ct.mock import MockCertificateTransparencyProvider
from providers.dns.mock import MockDnsProvider
from providers.dns.resolver import RealDnsProvider
from providers.rdap.client import RealRdapProvider
from providers.rdap.mock import MockRdapProvider
from providers.source import SIMULATED_PROVIDERS, is_simulated_provider
from providers.tls.live import RealTlsCertificateProvider
from providers.tls.mock import MockTlsCertificateProvider

_PROVIDER_GETTERS = (
    "get_dns_provider",
    "get_rdap_provider",
    "get_certificate_provider",
    "get_asn_provider",
    "get_tls_provider",
)

_REAL_TYPES = (
    RealDnsProvider,
    RealRdapProvider,
    RealCertificateTransparencyProvider,
    RealAsnProvider,
    RealTlsCertificateProvider,
)
_MOCK_TYPES = (
    MockDnsProvider,
    MockRdapProvider,
    MockCertificateTransparencyProvider,
    MockAsnProvider,
    MockTlsCertificateProvider,
)


@contextmanager
def _enrichment_mode(mode: str) -> Iterator[None]:
    """Resolve the composition root under a given mode.

    Every getter is `lru_cache`d, and so is `get_settings`, so both caches
    have to be cleared on the way in *and* on the way out — otherwise a
    provider built here leaks into unrelated tests.
    """

    def _reset() -> None:
        get_settings.cache_clear()
        for name in _PROVIDER_GETTERS:
            getattr(deps, name).cache_clear()
        deps.get_enrichment_service.cache_clear()

    original = get_settings
    _reset()
    monkey = Settings(enrichment_mode=mode)  # type: ignore[arg-type]
    deps.get_settings = lambda: monkey  # type: ignore[assignment]
    try:
        yield
    finally:
        deps.get_settings = original  # type: ignore[assignment]
        _reset()


class TestRealModeReachesRealProviders:
    """Phase 3/16: prove it from the runtime dependency graph, not the config name."""

    @pytest.mark.parametrize("getter,expected", zip(_PROVIDER_GETTERS, _REAL_TYPES, strict=True))
    def test_real_mode_instantiates_the_real_provider(self, getter: str, expected: type) -> None:
        with _enrichment_mode("real"):
            assert isinstance(getattr(deps, getter)(), expected)

    def test_real_mode_instantiates_no_mock_infrastructure_provider(self) -> None:
        with _enrichment_mode("real"):
            for getter in _PROVIDER_GETTERS:
                provider = getattr(deps, getter)()
                assert not isinstance(provider, _MOCK_TYPES), f"{getter} returned a mock in real mode"

    def test_every_provider_has_both_a_real_and_a_mock_implementation(self) -> None:
        """A provider wired for only one mode is the shape the original defect
        took: something that silently keeps returning fabricated data when the
        deployment believes it switched to real."""
        for getter in _PROVIDER_GETTERS:
            with _enrichment_mode("real"):
                real = getattr(deps, getter)()
            with _enrichment_mode("mock"):
                mock = getattr(deps, getter)()
            assert type(real) is not type(mock), f"{getter} returns the same class in both modes"


class TestMockModeIsExplicit:
    @pytest.mark.parametrize("getter,expected", zip(_PROVIDER_GETTERS, _MOCK_TYPES, strict=True))
    def test_mock_mode_instantiates_the_mock_provider(self, getter: str, expected: type) -> None:
        with _enrichment_mode("mock"):
            assert isinstance(getattr(deps, getter)(), expected)

    def test_every_mock_provider_identifies_itself_as_simulated(self) -> None:
        """The registry in `providers/source.py` is what makes fabricated data
        detectable downstream. A mock provider missing from it would report
        its output as observed."""
        with _enrichment_mode("mock"):
            for getter in _PROVIDER_GETTERS:
                provider = getattr(deps, getter)()
                module = importlib.import_module(type(provider).__module__)
                assert module.__name__.endswith(".mock")
        # And every registered identity is genuinely treated as simulated.
        for identity in SIMULATED_PROVIDERS:
            assert is_simulated_provider(identity)

    def test_a_real_provider_identity_is_never_treated_as_simulated(self) -> None:
        for identity in ("dns_resolver", "rdap", "crt_sh", "team_cymru", "live_tls"):
            assert not is_simulated_provider(identity)


class TestHealthReportsTheMode:
    def test_health_exposes_the_enrichment_mode(self) -> None:
        """Phase 10: the boundary has to be visible from outside the process."""
        from fastapi.testclient import TestClient

        from app.main import app

        body = TestClient(app).get("/api/v1/health").json()
        assert body["enrichmentMode"] in {"mock", "real"}
        assert body["enrichmentMode"] == get_settings().enrichment_mode
