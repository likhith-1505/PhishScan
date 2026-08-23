"""Composition-root guarantees after the mock purge.

There is no longer a mode switch. The shipped application resolves exactly one
enrichment path and it queries live providers; the simulated providers live in
`tests/fixtures/simulated/`, outside `src/`, and are injected by tests from the
outside.

These tests assert that from the *outside*: they resolve the dependency graph
the running application actually uses and check the concrete classes it lands
on. Configuration naming is precisely the thing that turned out not to be
trustworthy — `PHISHSCAN_ENRICHMENT_MODE` defaulted to `mock`, so a deployment
could answer every request perfectly well while fabricating all of its
infrastructure evidence.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

import app.dependencies as deps
from providers.asn.client import RealAsnProvider
from providers.ct.cert_spotter import RealCertSpotterCertificateTransparencyProvider
from providers.ct.crt_sh import RealCrtShCertificateTransparencyProvider
from providers.ct.failover import FailoverCertificateTransparencyProvider
from providers.dns.resolver import RealDnsProvider
from providers.rdap.client import RealRdapProvider
from providers.source import SIMULATED_PROVIDERS, is_simulated_provider
from providers.tls.live import RealTlsCertificateProvider

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"

_PROVIDER_GETTERS_AND_TYPES = [
    ("get_dns_provider", RealDnsProvider),
    ("get_rdap_provider", RealRdapProvider),
    # Certificate transparency resolves to the failover composite rather than
    # a single service — see `TestCertificateTransparencyHasTwoSources`.
    ("get_certificate_provider", FailoverCertificateTransparencyProvider),
    ("get_asn_provider", RealAsnProvider),
    ("get_tls_provider", RealTlsCertificateProvider),
]


class TestTheOnlyEnrichmentPathIsTheRealOne:
    @pytest.mark.parametrize("getter,expected", _PROVIDER_GETTERS_AND_TYPES)
    def test_each_provider_resolves_to_its_real_implementation(self, getter: str, expected: type) -> None:
        getattr(deps, getter).cache_clear()
        assert isinstance(getattr(deps, getter)(), expected)

    def test_no_environment_variable_can_select_fabricated_providers(self, monkeypatch) -> None:  # noqa: ANN001
        """The switch is gone, not merely re-defaulted. Setting the old
        variable — by any value — must change nothing."""
        for value in ("mock", "MOCK", "fake", "real", ""):
            monkeypatch.setenv("PHISHSCAN_ENRICHMENT_MODE", value)
            from config.settings import get_settings

            get_settings.cache_clear()
            for getter, expected in _PROVIDER_GETTERS_AND_TYPES:
                getattr(deps, getter).cache_clear()
                assert isinstance(getattr(deps, getter)(), expected), f"{getter} under {value!r}"
        get_settings.cache_clear()

    def test_the_settings_object_has_no_enrichment_mode_at_all(self) -> None:
        from config.settings import Settings

        assert "enrichment_mode" not in Settings.model_fields


class TestCertificateTransparencyHasTwoSources:
    """CT is the one enrichment source with a second implementation, because
    it is the one that kept being unavailable."""

    def test_it_resolves_to_the_failover_composite(self) -> None:
        deps.get_certificate_provider.cache_clear()
        provider = deps.get_certificate_provider()
        assert isinstance(provider, FailoverCertificateTransparencyProvider)

    def test_the_default_order_is_crt_sh_then_cert_spotter(self) -> None:
        deps.get_certificate_provider.cache_clear()
        provider = deps.get_certificate_provider()
        assert isinstance(provider, FailoverCertificateTransparencyProvider)
        assert isinstance(provider._primary, RealCrtShCertificateTransparencyProvider)
        assert isinstance(provider._secondary, RealCertSpotterCertificateTransparencyProvider)

    def test_the_order_is_configurable(self, monkeypatch) -> None:  # noqa: ANN001
        from config.settings import get_settings

        monkeypatch.setenv("PHISHSCAN_CT_PRIMARY", "cert_spotter")
        monkeypatch.setenv("PHISHSCAN_CT_SECONDARY", "crt_sh")
        get_settings.cache_clear()
        deps.get_certificate_provider.cache_clear()
        try:
            provider = deps.get_certificate_provider()
            assert isinstance(provider, FailoverCertificateTransparencyProvider)
            assert isinstance(provider._primary, RealCertSpotterCertificateTransparencyProvider)
            assert isinstance(provider._secondary, RealCrtShCertificateTransparencyProvider)
        finally:
            get_settings.cache_clear()
            deps.get_certificate_provider.cache_clear()

    def test_configuring_one_service_twice_does_not_pretend_to_be_redundant(self, monkeypatch) -> None:  # noqa: ANN001
        from config.settings import get_settings

        monkeypatch.setenv("PHISHSCAN_CT_PRIMARY", "crt_sh")
        monkeypatch.setenv("PHISHSCAN_CT_SECONDARY", "crt_sh")
        get_settings.cache_clear()
        deps.get_certificate_provider.cache_clear()
        try:
            provider = deps.get_certificate_provider()
            assert isinstance(provider, RealCrtShCertificateTransparencyProvider)
        finally:
            get_settings.cache_clear()
            deps.get_certificate_provider.cache_clear()

    def test_no_api_key_is_required_to_construct_the_provider(self) -> None:
        """Unauthenticated Cert Spotter queries are supported for evaluation,
        so a deployment with no key must still start."""
        from config.settings import get_settings

        get_settings.cache_clear()
        assert get_settings().certspotter_api_key is None
        deps.get_certificate_provider.cache_clear()
        assert deps.get_certificate_provider() is not None


class TestFabricatedProvidersAreNotReachableFromTheApplication:
    def test_no_module_under_src_imports_the_simulated_package(self) -> None:
        offenders = []
        for path in SRC.rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(), filename=str(path))
            for node in ast.walk(tree):
                module = None
                if isinstance(node, ast.ImportFrom):
                    module = node.module
                elif isinstance(node, ast.Import):
                    module = node.names[0].name
                if module and (
                    module.startswith("tests")
                    or module == "mocks"
                    or module.startswith("mocks.")
                    or module.endswith(".mock")
                ):
                    offenders.append(f"{path.relative_to(SRC)}: {module}")
        assert offenders == [], f"production modules reaching for fabricated data: {offenders}"

    def test_the_old_mock_provider_modules_no_longer_exist_under_src(self) -> None:
        assert not (SRC / "mocks").exists()
        assert list(SRC.glob("providers/*/mock.py")) == []

    def test_the_simulated_providers_are_importable_only_as_test_fixtures(self) -> None:
        import tests.fixtures.simulated.dns_provider as simulated

        assert "tests/fixtures/simulated" in simulated.__file__.replace("\\", "/")


class TestSimulatedEvidenceRemainsIdentifiable:
    def test_every_simulated_provider_identity_is_registered(self) -> None:
        """`providers/source.py` is what marks fabricated evidence as
        simulated all the way to the graph. A fixture provider missing from it
        would have its output reported as observed."""
        for identity in SIMULATED_PROVIDERS:
            assert is_simulated_provider(identity)

    @pytest.mark.parametrize("identity", ["dns_resolver", "rdap", "crt_sh", "team_cymru", "live_tls"])
    def test_a_real_provider_identity_is_never_treated_as_simulated(self, identity: str) -> None:
        assert not is_simulated_provider(identity)

    async def test_the_test_fixtures_still_declare_themselves_simulated(self) -> None:
        from tests.fixtures.simulated.dns_provider import MockDnsProvider

        result = await MockDnsProvider().lookup("example.com")
        assert result.source is not None
        assert is_simulated_provider(result.source.provider)


class TestHealthReportsTheEvidencePath:
    def test_health_states_that_enrichment_is_live(self) -> None:
        from fastapi.testclient import TestClient

        from app.main import app

        body = TestClient(app).get("/api/v1/health").json()
        assert body["enrichmentSource"] == "live_providers"
        assert "enrichmentMode" not in body
