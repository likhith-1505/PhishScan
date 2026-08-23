"""Regression tests for fabricated infrastructure masquerading as observed.

The bug: an investigation run with `PHISHSCAN_ENRICHMENT_MODE=mock`
produced an IP, ASN and nameservers for a real domain that were generated
by deterministic simulators, and nothing in the result, the persisted
record, the API response or the UI distinguished them from resolved ones.
The DNS category label (`evidence_source="dns"`) is identical either way,
so the fabricated values read as observed evidence.

These lock down the distinction end to end.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from domain.investigation.enums import EnrichmentProvenance
from domain.investigation.models import InvestigationResult
from providers.asn.interface import AsnResult
from providers.dns.interface import DnsLookupResult
from providers.source import SIMULATED_PROVIDERS, EnrichmentSource, is_simulated_provider
from repositories.investigation_repository import SqliteInvestigationRepository
from repositories.sqlite_store import SqliteStore
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.enrichment.service import EnrichmentService
from services.investigation.orchestrator import InvestigationService
from tests.conftest import LEGITIMATE_HOSTNAME
from tests.fixtures.simulated.asn_provider import MockAsnProvider
from tests.fixtures.simulated.ct_provider import MockCertificateTransparencyProvider
from tests.fixtures.simulated.dns_provider import MockDnsProvider
from tests.fixtures.simulated.rdap_provider import MockRdapProvider
from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider


def _mock_enrichment_service() -> EnrichmentService:
    return EnrichmentService(
        dns_provider=MockDnsProvider(),
        rdap_provider=MockRdapProvider(),
        certificate_provider=MockCertificateTransparencyProvider(),
        asn_provider=MockAsnProvider(),
        tls_provider=MockTlsCertificateProvider(),
    )


class TestProviderIdentity:
    def test_every_mock_provider_is_registered_as_simulated(self) -> None:
        """A simulator that isn't registered would report its fabricated
        output as observed — the exact failure this guards."""
        assert is_simulated_provider("mock_dns")
        assert is_simulated_provider("mock_rdap")
        assert is_simulated_provider("mock_ct")
        assert is_simulated_provider("mock_asn")

    @pytest.mark.parametrize("provider", ["dns_resolver", "rdap", "crt_sh", "team_cymru"])
    def test_real_providers_are_not_simulated(self, provider: str) -> None:
        assert not is_simulated_provider(provider)

    async def test_each_mock_provider_declares_a_registered_identity(self) -> None:
        """The registry and the providers must not drift apart."""
        dns = await MockDnsProvider().lookup(LEGITIMATE_HOSTNAME)
        rdap = await MockRdapProvider().lookup(LEGITIMATE_HOSTNAME)
        ct = await MockCertificateTransparencyProvider().lookup(LEGITIMATE_HOSTNAME)
        asn = await MockAsnProvider().lookup("93.184.216.34")

        for result in (dns, rdap, ct, asn):
            assert result.source is not None
            assert result.source.provider in SIMULATED_PROVIDERS, result.source.provider


class TestEnrichmentProvenanceDerivation:
    async def test_all_mock_enrichment_is_simulated(self) -> None:
        enrichment = await _mock_enrichment_service().enrich(LEGITIMATE_HOSTNAME)
        assert enrichment.provenance is EnrichmentProvenance.SIMULATED

    def test_all_real_enrichment_is_observed(self) -> None:
        now = datetime.now(UTC)
        enrichment = EnrichmentResult(
            hostname=LEGITIMATE_HOSTNAME,
            dns=DnsLookupResult(
                hostname=LEGITIMATE_HOSTNAME,
                records=[],
                source=EnrichmentSource(provider="dns_resolver", retrieved_at=now),
            ),
            rdap=None,
            certificate_transparency=None,
            asn_coverage=AsnCoverage(),
        )
        assert enrichment.provenance is EnrichmentProvenance.OBSERVED

    def test_a_single_simulator_taints_a_mixed_result(self) -> None:
        """Real DNS plus a mock ASN is not an observed investigation — the
        conservative answer is the only honest one."""
        now = datetime.now(UTC)
        enrichment = EnrichmentResult(
            hostname=LEGITIMATE_HOSTNAME,
            dns=DnsLookupResult(
                hostname=LEGITIMATE_HOSTNAME,
                records=[],
                source=EnrichmentSource(provider="dns_resolver", retrieved_at=now),
            ),
            rdap=None,
            certificate_transparency=None,
            asn_coverage=AsnCoverage(),
        )
        mocked_asn = enrichment.model_copy(
            update={
                "asn_coverage": AsnCoverage.of(
                    AsnResult(
                        ip_address="93.184.216.34",
                        asn="AS1",
                        organization="x",
                        source=EnrichmentSource(provider="mock_asn", retrieved_at=now),
                    )
                )
            }
        )
        assert mocked_asn.provenance is EnrichmentProvenance.SIMULATED

    def test_no_provider_data_is_unknown_not_observed(self) -> None:
        """With nothing returned there is no evidence to characterize;
        claiming "observed" would be an assertion the data cannot support."""
        enrichment = EnrichmentResult(
            hostname=LEGITIMATE_HOSTNAME, dns=None, rdap=None, certificate_transparency=None, asn_coverage=AsnCoverage()
        )
        assert enrichment.provenance is EnrichmentProvenance.UNKNOWN


class TestInvestigationCarriesProvenance:
    async def test_a_mock_investigation_is_marked_simulated(
        self, investigation_service: InvestigationService
    ) -> None:
        """The headline regression: the fabricated IP is still returned, but
        the result no longer claims it was observed."""
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}/login")

        assert result.enrichment_provenance is EnrichmentProvenance.SIMULATED
        assert result.infrastructure.ip_address is not None, "mock still produces an IP"

    async def test_provenance_survives_persistence(
        self, tmp_path, investigation_service: InvestigationService
    ) -> None:  # type: ignore[no-untyped-def]
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}/login")
        repo = SqliteInvestigationRepository(SqliteStore(str(tmp_path / "p.db")))
        tracking = await repo.get(result.id)
        assert tracking is None  # not stored by the service under test

        stored = await investigation_service.get(result.id)
        assert stored.enrichment_provenance is EnrichmentProvenance.SIMULATED

    def test_records_predating_the_field_load_as_unknown(self) -> None:
        """Legacy rows must not be silently upgraded to "observed" — they
        genuinely cannot be characterized from what was stored."""
        assert (
            InvestigationResult.model_fields["enrichment_provenance"].default
            is EnrichmentProvenance.UNKNOWN
        )


class TestApiSerializationPreservesProvenance:
    def test_the_investigation_response_states_its_provenance(self) -> None:
        """The frontend cannot warn about fabricated infrastructure if the
        wire response doesn't carry the distinction."""
        from fastapi.testclient import TestClient

        from app.main import app

        client = TestClient(app)
        created = client.post(
            "/api/v1/investigations", json={"url": f"https://{LEGITIMATE_HOSTNAME}/login"}
        )

        assert created.status_code == 201
        body = created.json()
        # The suite runs against mock providers (see conftest), so this must
        # report simulated — never absent, and never "observed".
        assert body["enrichmentProvenance"] == "simulated"

        fetched = client.get(f"/api/v1/investigations/{body['id']}").json()
        assert fetched["enrichmentProvenance"] == "simulated"

    def test_provenance_is_not_stripped_by_exclude_none(self) -> None:
        """`response_model_exclude_none=True` drops absent fields; provenance
        is always present, so it must always reach the client."""
        from fastapi.testclient import TestClient

        from app.main import app

        client = TestClient(app)
        body = client.post(
            "/api/v1/investigations", json={"url": f"https://{LEGITIMATE_HOSTNAME}/x"}
        ).json()

        assert "enrichmentProvenance" in body


class TestSimulatedDataIsNotPresentedAsCurrentResolution:
    async def test_mock_ip_is_deterministic_from_the_hostname_not_dns(self) -> None:
        """Demonstrates the original defect's mechanism: the mock address is
        decided from the hostname alone, so it is stable, plausible-looking,
        and entirely unrelated to what the domain actually resolves to."""
        from tests.fixtures.simulated.fixtures import resolve_fixture

        first = resolve_fixture("example.invalid").ip_addresses
        second = resolve_fixture("example.invalid").ip_addresses
        other = resolve_fixture("different.invalid").ip_addresses

        assert first == second, "decided from the hostname, so it never varies"
        assert set(first).isdisjoint(other)
        # Whatever it is, the result carrying it must say it was simulated —
        # that is the property that stops it reading as a resolved address.
        enrichment = await _mock_enrichment_service().enrich("example.invalid")
        assert enrichment.dns is not None
        assert enrichment.dns.ip_addresses == list(first)
        assert enrichment.provenance is EnrichmentProvenance.SIMULATED
