"""Structural guards: fabricated data cannot reach a real investigation.

These are deliberately crude — they read source files and walk imports rather
than exercising behaviour. That is the point: behavioural tests can only
catch a fallback that some input actually reaches, and the failure mode being
guarded against here is a path nobody thought to exercise. A grep-shaped test
fails on the *edit* that introduces the problem.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
TESTS = pathlib.Path(__file__).resolve().parent

# The enrichment providers whose job is to fabricate data. Everything else in
# `src/` importing from `mocks/` is what this file exists to catch.
_SANCTIONED_MOCK_IMPORTERS = {
    "providers/dns/mock.py",
    "providers/rdap/mock.py",
    "providers/ct/mock.py",
    "providers/asn/mock.py",
    "providers/tls/mock.py",
    # The semantic/graph detectors are unimplemented in every build of this
    # product, which is reported as `isMock: true` on every investigation
    # regardless of enrichment mode. They are a known, labelled gap in the
    # *assessment* layer — not infrastructure evidence — and are listed here
    # so that status stays explicit rather than merely tolerated.
    "services/detection/semantic.py",
    "services/detection/graph.py",
}


def _python_files(root: pathlib.Path) -> list[pathlib.Path]:
    return [p for p in root.rglob("*.py") if "__pycache__" not in p.parts]


def _imported_modules(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


class TestProductionCodeCannotReachFabricatedData:
    def test_only_sanctioned_modules_import_the_mocks_package(self) -> None:
        offenders = []
        for path in _python_files(SRC):
            relative = path.relative_to(SRC).as_posix()
            if relative.startswith("mocks/") or relative in _SANCTIONED_MOCK_IMPORTERS:
                continue
            if any(m == "mocks" or m.startswith("mocks.") for m in _imported_modules(path)):
                offenders.append(relative)
        assert offenders == [], f"production modules importing fabricated data: {offenders}"

    def test_production_code_never_imports_the_test_suite(self) -> None:
        offenders = [
            path.relative_to(SRC).as_posix()
            for path in _python_files(SRC)
            if any(m == "tests" or m.startswith("tests.") for m in _imported_modules(path))
        ]
        assert offenders == [], f"production modules importing test fixtures: {offenders}"

    def test_no_real_provider_imports_its_mock_counterpart(self) -> None:
        """The specific shape of "fall back to fixture data on failure": a real
        provider that can reach its own simulator."""
        real_providers = [
            SRC / "providers/dns/resolver.py",
            SRC / "providers/rdap/client.py",
            SRC / "providers/ct/crt_sh.py",
            SRC / "providers/asn/client.py",
            SRC / "providers/tls/live.py",
        ]
        for path in real_providers:
            modules = _imported_modules(path)
            assert not any("mock" in m for m in modules), f"{path.name} can reach a mock implementation"
            assert not any(m == "mocks" or m.startswith("mocks.") for m in modules), path.name


class TestNoHardcodedInvestigationFactsOutsideFixtures:
    """No specific domain's infrastructure may be written into logic.

    Scoped to values that could only be a hardcoded observation. The fixture
    module is exempt by design — that is where fabricated data is *supposed*
    to live, clearly labelled — as are tests.
    """

    _FORBIDDEN = (
        "122.63.3.26",
        "70.16.38.180",
        "AS32026",
        "Established Domain Registrar",
        "Let's Encrypt Authority X3",
        "ns1.cloudflare.com",
        "lukstack.com",
    )

    @pytest.mark.parametrize("needle", _FORBIDDEN)
    def test_value_appears_only_in_fixtures_or_tests(self, needle: str) -> None:
        offenders = []
        for path in _python_files(SRC):
            relative = path.relative_to(SRC).as_posix()
            if relative.startswith("mocks/"):
                continue
            text = path.read_text()
            if needle in text:
                offenders.append(relative)
        assert offenders == [], f"{needle!r} is hardcoded in production logic: {offenders}"


class TestProviderFailureNeverProducesData:
    """Every real provider raises on failure. None returns a usable-looking
    result that a caller could mistake for an observation."""

    async def test_a_failing_provider_yields_none_and_a_failed_diagnostic(self) -> None:
        from domain.investigation.diagnostics import ProviderStatus
        from providers.asn.mock import MockAsnProvider
        from providers.ct.interface import (
            CertificateTransparencyProvider,
            CertificateTransparencyResult,
        )
        from providers.dns.mock import MockDnsProvider
        from providers.errors import ProviderError, ProviderErrorCode
        from providers.rdap.mock import MockRdapProvider
        from providers.tls.mock import MockTlsCertificateProvider
        from services.enrichment.service import EnrichmentService

        class ExplodingCt(CertificateTransparencyProvider):
            async def lookup(self, hostname: str) -> CertificateTransparencyResult:
                raise ProviderError(ProviderErrorCode.CT_UNAVAILABLE, "crt.sh returned HTTP 502")

        service = EnrichmentService(
            dns_provider=MockDnsProvider(),
            rdap_provider=MockRdapProvider(),
            certificate_provider=ExplodingCt(),
            asn_provider=MockAsnProvider(),
            tls_provider=MockTlsCertificateProvider(),
        )
        result = await service.enrich("example.test")

        assert result.certificate_transparency is None, "a failed lookup produced a result object"
        ct = next(d for d in result.diagnostics if d.provider == "certificate_transparency")
        assert ct.status is ProviderStatus.FAILED
        assert ct.error_code == ProviderErrorCode.CT_UNAVAILABLE
        assert ct.record_count is None
        # ...and the rest of the investigation is unaffected.
        assert result.dns is not None
        assert result.rdap is not None
