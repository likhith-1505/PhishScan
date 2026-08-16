from __future__ import annotations

import ast
import inspect

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.dataset import cold_start
from ml.dataset.cold_start import (
    ColdStartGroup,
    ColdStartThresholds,
    classify,
    derive_thresholds_from_distribution,
    stratify_samples,
)
from ml.dataset.labels import Label
from tests.ml.conftest import make_domain_node, make_edge, make_ip_node
from tests.ml.dataset.conftest import make_graph_sample, trivial_graph


def _graph_with_n_ips(domain: str, n: int) -> InfrastructureGraph:
    ips = [make_ip_node(f"10.0.0.{i}") for i in range(n)]
    edges = [make_edge(f"domain:{domain}", f"ip:10.0.0.{i}", EdgeType.RESOLVES_TO) for i in range(n)]
    return InfrastructureGraph(nodes=[make_domain_node(domain, is_subject=True), *ips], edges=edges)


class TestClassify:
    def test_zero_neighbours_is_zero_group(self) -> None:
        assert classify(0) is ColdStartGroup.ZERO

    def test_within_sparse_range(self) -> None:
        thresholds = ColdStartThresholds(sparse_max=2, medium_max=5)
        assert classify(1, thresholds) is ColdStartGroup.SPARSE
        assert classify(2, thresholds) is ColdStartGroup.SPARSE

    def test_within_medium_range(self) -> None:
        thresholds = ColdStartThresholds(sparse_max=2, medium_max=5)
        assert classify(3, thresholds) is ColdStartGroup.MEDIUM
        assert classify(5, thresholds) is ColdStartGroup.MEDIUM

    def test_above_medium_is_dense(self) -> None:
        thresholds = ColdStartThresholds(sparse_max=2, medium_max=5)
        assert classify(6, thresholds) is ColdStartGroup.DENSE
        assert classify(100, thresholds) is ColdStartGroup.DENSE


class TestStratifySamples:
    def test_groups_samples_by_neighbour_count(self) -> None:
        zero = make_graph_sample(sample_id="zero", target_domain="zero.example", graph=trivial_graph("zero.example"))
        sparse = make_graph_sample(sample_id="sparse", target_domain="sparse.example", graph=_graph_with_n_ips("sparse.example", 1))
        dense = make_graph_sample(sample_id="dense", target_domain="dense.example", graph=_graph_with_n_ips("dense.example", 10))

        groups = stratify_samples([zero, sparse, dense])

        assert [s.sample_id for s in groups[ColdStartGroup.ZERO]] == ["zero"]
        assert [s.sample_id for s in groups[ColdStartGroup.SPARSE]] == ["sparse"]
        assert [s.sample_id for s in groups[ColdStartGroup.DENSE]] == ["dense"]

    def test_every_group_key_is_present_even_if_empty(self) -> None:
        groups = stratify_samples([])
        assert set(groups.keys()) == set(ColdStartGroup)


class TestDeriveThresholdsFromDistribution:
    def test_falls_back_to_defaults_with_too_few_samples(self) -> None:
        samples = [make_graph_sample(sample_id="a", graph=_graph_with_n_ips("a.example", 1), target_domain="a.example")]
        thresholds = derive_thresholds_from_distribution(samples)
        assert thresholds == ColdStartThresholds()

    def test_derives_thresholds_from_a_real_distribution(self) -> None:
        samples = [
            make_graph_sample(sample_id=str(i), target_domain=f"d{i}.example", graph=_graph_with_n_ips(f"d{i}.example", i + 1))
            for i in range(9)
        ]
        thresholds = derive_thresholds_from_distribution(samples)
        assert thresholds.sparse_max < thresholds.medium_max


class TestNeverUsesLabels:
    def test_stratification_gives_the_same_grouping_regardless_of_label(self) -> None:
        graph = _graph_with_n_ips("x.example", 3)
        phishing_sample = make_graph_sample(sample_id="p", target_domain="x.example", graph=graph, label=Label.PHISHING)
        legitimate_sample = make_graph_sample(sample_id="l", target_domain="x.example", graph=graph, label=Label.LEGITIMATE)

        assert classify(cold_start.neighbour_count_of(phishing_sample)) == classify(cold_start.neighbour_count_of(legitimate_sample))

    def test_module_source_never_reads_the_label_attribute(self) -> None:
        """Structural guard, not just behavioural: walks this module's own
        AST looking for any `.label` attribute access, the same technique
        `tests/ml/test_leakage_policy.py` uses for `.severity`."""
        source = inspect.getsource(cold_start)
        tree = ast.parse(source)
        label_accesses = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "label"]
        assert label_accesses == []
