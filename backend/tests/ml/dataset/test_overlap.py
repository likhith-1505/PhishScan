from __future__ import annotations

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.dataset.overlap import compute_overlap_diagnostics
from tests.ml.conftest import make_asn_node, make_domain_node, make_edge, make_ip_node
from tests.ml.dataset.conftest import make_graph_sample


def _graph_with_ip_and_asn(domain: str, ip: str, asn: str) -> InfrastructureGraph:
    return InfrastructureGraph(
        nodes=[make_domain_node(domain, is_subject=True), make_ip_node(ip), make_asn_node(asn)],
        edges=[
            make_edge(f"domain:{domain}", f"ip:{ip}", EdgeType.RESOLVES_TO),
            make_edge(f"ip:{ip}", f"asn:{asn}", EdgeType.ANNOUNCED_BY),
        ],
    )


class TestOverlapDiagnostics:
    def test_no_overlap_between_disjoint_splits(self) -> None:
        train = [make_graph_sample(sample_id="t1", target_domain="a.example", graph=_graph_with_ip_and_asn("a.example", "1.1.1.1", "AS1"))]
        test = [make_graph_sample(sample_id="e1", target_domain="b.example", graph=_graph_with_ip_and_asn("b.example", "2.2.2.2", "AS2"))]

        report = compute_overlap_diagnostics(train, [], test)

        assert report.train_vs_test.target_domain.shared_count == 0
        assert report.train_vs_test.ip.shared_count == 0
        assert report.train_vs_test.asn.shared_count == 0

    def test_shared_infrastructure_is_detected_and_reported_not_removed(self) -> None:
        """Same ASN reused by two different target domains across splits —
        overlap must be *measured*, never silently dropped."""
        train = [make_graph_sample(sample_id="t1", target_domain="a.example", graph=_graph_with_ip_and_asn("a.example", "1.1.1.1", "AS-SHARED"))]
        test = [make_graph_sample(sample_id="e1", target_domain="b.example", graph=_graph_with_ip_and_asn("b.example", "2.2.2.2", "AS-SHARED"))]

        report = compute_overlap_diagnostics(train, [], test)

        assert report.train_vs_test.asn.shared_count == 1
        assert report.train_vs_test.asn.left_count == 1
        assert report.train_vs_test.asn.right_count == 1
        # The overlap-carrying samples are still present in both splits —
        # nothing about computing this diagnostic removes anything.
        assert len(train) == 1
        assert len(test) == 1

    def test_same_target_domain_observed_in_two_splits_is_reported(self) -> None:
        graph = _graph_with_ip_and_asn("repeat.example", "3.3.3.3", "AS3")
        train = [make_graph_sample(sample_id="t1", target_domain="repeat.example", graph=graph)]
        test = [make_graph_sample(sample_id="e1", target_domain="repeat.example", graph=graph)]

        report = compute_overlap_diagnostics(train, [], test)

        assert report.train_vs_test.target_domain.shared_count == 1

    def test_jaccard_is_one_for_identical_sets(self) -> None:
        graph = _graph_with_ip_and_asn("same.example", "4.4.4.4", "AS4")
        samples = [make_graph_sample(sample_id="s1", target_domain="same.example", graph=graph)]

        report = compute_overlap_diagnostics(samples, [], samples)

        assert report.train_vs_test.target_domain.jaccard == 1.0

    def test_jaccard_is_zero_when_both_sides_empty(self) -> None:
        report = compute_overlap_diagnostics([], [], [])
        assert report.train_vs_test.ip.jaccard == 0.0
        assert report.train_vs_test.ip.shared_count == 0

    def test_all_three_pairwise_reports_are_computed(self) -> None:
        graph = _graph_with_ip_and_asn("x.example", "5.5.5.5", "AS5")
        samples = [make_graph_sample(sample_id="s1", target_domain="x.example", graph=graph)]

        report = compute_overlap_diagnostics(samples, samples, samples)

        assert report.train_vs_validation.target_domain.shared_count == 1
        assert report.train_vs_test.target_domain.shared_count == 1
        assert report.validation_vs_test.target_domain.shared_count == 1
