from __future__ import annotations

from datetime import UTC, datetime

from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.enums import Classification, GraphContextStrength, RiskCategory
from domain.report.models import (
    Assessment,
    ExecutiveSummary,
    GraphContextSummary,
    InfrastructureAnalysis,
    ModelStatus,
    ReportMetadata,
    SecurityReport,
)
from repositories.report_repository import InMemoryReportRepository


def _report(report_id: str, investigation_id: str) -> SecurityReport:
    return SecurityReport(
        metadata=ReportMetadata(
            report_id=report_id,
            investigation_id=investigation_id,
            generated_at=datetime(2026, 1, 1, tzinfo=UTC),
            target_url=f"https://{investigation_id}.example.com",
            domain=f"{investigation_id}.example.com",
            verdict=RiskCategory.LOW,
            classification=Classification.LEGITIMATE,
            risk_score=5,
        ),
        executive_summary=ExecutiveSummary(
            narrative="test", findings_count=0, related_domains_count=0,
            evidence_coverage=100, recommended_disposition="none",
        ),
        assessment=Assessment(
            verdict=RiskCategory.LOW, classification=Classification.LEGITIMATE,
            risk_score=5, model_confidence=80, evidence_coverage=100,
            model_status=ModelStatus.EXPERIMENTAL,
        ),
        findings=[],
        infrastructure=InfrastructureAnalysis(
            graph=InfrastructureGraph(nodes=[], edges=[]),
            graph_context=GraphContextSummary(
                strength=GraphContextStrength.LIMITED, node_count=0, edge_count=0,
                target_degree=0, neighbor_count=0, related_domain_count=0,
            ),
            observations=[],
        ),
        technical_evidence=[],
        evidence_sources=[],
        recommendation="none",
        disclaimers=[],
    )


class TestInMemoryReportRepository:
    async def test_create_then_get_round_trips(self) -> None:
        repo = InMemoryReportRepository()
        report = _report("report_1", "inv_1")

        await repo.create(report)
        fetched = await repo.get("report_1")

        assert fetched == report

    async def test_get_missing_report_returns_none(self) -> None:
        repo = InMemoryReportRepository()
        assert await repo.get("does-not-exist") is None

    async def test_list_is_empty_initially(self) -> None:
        repo = InMemoryReportRepository()
        assert await repo.list() == []

    async def test_list_returns_most_recently_created_first(self) -> None:
        repo = InMemoryReportRepository()
        await repo.create(_report("report_1", "inv_1"))
        await repo.create(_report("report_2", "inv_2"))
        await repo.create(_report("report_3", "inv_3"))

        listed = await repo.list()

        assert [r.metadata.report_id for r in listed] == ["report_3", "report_2", "report_1"]

    async def test_recreating_the_same_id_overwrites_without_duplicating_the_listing(self) -> None:
        repo = InMemoryReportRepository()
        await repo.create(_report("report_1", "inv_1"))
        updated = _report("report_1", "inv_1").model_copy(update={"recommendation": "updated"})
        await repo.create(updated)

        listed = await repo.list()

        assert len(listed) == 1
        assert listed[0].recommendation == "updated"
