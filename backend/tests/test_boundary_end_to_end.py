"""Bug hunt #15 success criterion, made executable: one canonical
investigation, the same semantics after a restart, in a report, and in a
comparison.

The individual layers are covered elsewhere (`test_sqlite_persistence.py`,
`test_report_builder.py`, `test_evidence_traceability.py`,
`test_investigation_comparison.py`). This test follows *one specific fact*
— the target's resolved IP address — through every boundary at once, so a
future serialization/persistence/report drift that no single-layer test
happens to catch still fails here.
"""

from __future__ import annotations

import pytest

from domain.errors import TargetMismatchError
from domain.infrastructure.enums import NodeType
from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.comparison import compare_investigations
from domain.investigation.enums import InvestigationStatus
from domain.investigation.models import Investigation, InvestigationResult
from domain.investigation.url import NormalizedUrl
from repositories.investigation_repository import SqliteInvestigationRepository
from repositories.report_repository import SqliteReportRepository
from repositories.sqlite_store import SqliteStore
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from tests.conftest import LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME


def _ip_labels(graph: InfrastructureGraph) -> set[str]:
    return {n.label for n in graph.nodes if n.type is NodeType.IP}


def _tracking_for(result: InvestigationResult) -> Investigation:
    url = NormalizedUrl(
        original=result.url,
        scheme="https",
        hostname=result.domain,
        port=None,
        path="",
        query=None,
        canonical=f"https://{result.domain}",
    )
    return Investigation(
        id=result.id,
        target_url=url,
        created_at=result.submitted_at,
        status=InvestigationStatus.COMPLETED,
    ).with_result(result, completed_at=result.completed_at or result.submitted_at)


class TestOneFactThroughEveryBoundary:
    async def test_resolved_ip_is_the_same_fact_everywhere(
        self, tmp_path, investigation_service: InvestigationService
    ) -> None:  # type: ignore[no-untyped-def]
        db = str(tmp_path / "phishscan.db")

        # 1. investigate
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        ips = _ip_labels(result.infrastructure_graph)
        assert ips, "fixture must resolve at least one IP for this test to mean anything"
        assert result.infrastructure.ip_address in ips

        # 2. persist, then 3. "restart" — a brand-new store + repo over the same file
        await SqliteInvestigationRepository(SqliteStore(db)).create(_tracking_for(result))
        restored = await SqliteInvestigationRepository(SqliteStore(db)).get(result.id)
        assert restored is not None and restored.result is not None
        assert restored.result == result, "the whole result round-trips byte-identically"
        assert _ip_labels(restored.result.infrastructure_graph) == ips

        # 4. generate a report from the *restored* result, persist it, reopen
        report = ReportBuilder().build(restored.result)
        await SqliteReportRepository(SqliteStore(db)).create(report)
        restored_report = await SqliteReportRepository(SqliteStore(db)).get(report.metadata.report_id)
        assert restored_report is not None

        # the report's graph IS the investigation's graph — same IPs, same node ids
        assert _ip_labels(restored_report.infrastructure.graph) == ips
        assert {n.id for n in restored_report.infrastructure.graph.nodes} == {
            n.id for n in result.infrastructure_graph.nodes
        }
        assert restored_report.metadata.investigation_id == result.id
        assert restored_report.assessment.risk_score == result.risk_score
        assert restored_report.metadata.domain == result.domain

        # 5. comparison: a different target is rejected on canonical domain...
        other = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}/")
        with pytest.raises(TargetMismatchError):
            compare_investigations(restored.result, other)

        # ...and the restored result vs the original (same target, same
        # graph) is zero infrastructure change, compared by canonical id.
        same = compare_investigations(restored.result, result)
        assert same.added_nodes == [] and same.removed_nodes == []
        assert same.added_edges == [] and same.removed_edges == []
        assert same.unchanged_node_count == len(result.infrastructure_graph.nodes)
        assert same.unchanged_edge_count == len(result.infrastructure_graph.edges)
