from __future__ import annotations

from datetime import UTC, datetime

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.dataset.graph_provider import SyntheticGraphProvider
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.supervised_training import SupervisedTrainingConfig
from ml.graphsage.threshold import ThresholdCriterion
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.training import SemanticTrainingConfig
from tests.ml.conftest import make_asn_node, make_domain_node, make_edge, make_ip_node
from tests.ml.dataset.conftest import make_normalized_sample

__all__ = ["make_normalized_sample", "small_comparison_config", "graph_with_n_ips"]


def utc(year: int, month: int, day: int) -> datetime:
    return datetime(year, month, day, tzinfo=UTC)


def graph_with_n_ips(domain: str, n: int, *, first_seen: datetime) -> InfrastructureGraph:
    ips = [make_ip_node(f"10.0.{n}.{i}", first_seen=first_seen) for i in range(n)]
    edges = [make_edge(f"domain:{domain}", f"ip:10.0.{n}.{i}", EdgeType.RESOLVES_TO, first_seen=first_seen) for i in range(n)]
    asn = make_asn_node(f"AS{n}", first_seen=first_seen) if n > 0 else None
    nodes = [make_domain_node(domain, is_subject=True, first_seen=first_seen), *ips]
    if asn:
        nodes.append(asn)
        edges += [make_edge(f"ip:10.0.{n}.{i}", f"asn:AS{n}", EdgeType.ANNOUNCED_BY, first_seen=first_seen) for i in range(n)]
    return InfrastructureGraph(nodes=nodes, edges=edges)


def small_comparison_config(seed: int = 4242):  # type: ignore[no-untyped-def]
    from ml.experiments.config import ComparisonExperimentConfig

    return ComparisonExperimentConfig(
        experiment_id="test-comparison",
        dataset_description="synthetic fixture (test only)",
        graph_encoder_config=GraphSAGEConfig(seed=seed, embedding_dimension=8, hidden_dimension=16, fanout_per_layer=(5, 5)),
        graph_training_config=SupervisedTrainingConfig(random_seed=seed, epochs=3, batch_size=4, early_stopping=False),
        semantic_encoder_config=SemanticEncoderConfig(
            seed=seed, max_sequence_length=32, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16
        ),
        semantic_training_config=SemanticTrainingConfig(random_seed=seed, epochs=3, batch_size=4, early_stopping=False),
        threshold_criterion=ThresholdCriterion.MAX_F1,
        random_seed=seed,
    )


def empty_graph_provider() -> SyntheticGraphProvider:
    return SyntheticGraphProvider(graphs={})
