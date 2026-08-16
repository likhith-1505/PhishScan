"""Part 12 (cold-start) and Part 13 (sparse graph) — the milestone's hard
acceptance criteria, run against the actual `GraphSAGEInferenceService`
a real caller would use, not just the model in isolation.
"""

from __future__ import annotations

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.graphsage.inference import GraphSAGEInferenceService
from ml.graphsage.model import GraphSAGE, GraphSAGEConfig
from ml.graphsage.seeding import seed_everything
from ml.graphsage.training import GraphSAGETrainer, TrainingSample
from tests.ml.conftest import REFERENCE_TIME, make_domain_node, make_edge, make_ip_node


def _graph(hostname: str, ip: str) -> InfrastructureGraph:
    return InfrastructureGraph(
        nodes=[make_domain_node(hostname, is_subject=True), make_ip_node(ip)],
        edges=[make_edge(f"domain:{hostname}", f"ip:{ip}", EdgeType.RESOLVES_TO)],
    )


class TestColdStart:
    """Part 12 — a hard acceptance criterion: training graph {A, B, C, D},
    inference graph {X, Y, Z}, X never appears in training, and the service
    must still produce an embedding for it — no training-time lookup."""

    def test_service_embeds_a_domain_never_seen_during_training(self) -> None:
        training_samples = [
            TrainingSample(graph=_graph(h, ip), reference_time=REFERENCE_TIME)
            for h, ip in [("a.example", "10.0.0.1"), ("b.example", "10.0.0.2"), ("c.example", "10.0.0.3"), ("d.example", "10.0.0.4")]
        ]
        training_hostnames = {"a.example", "b.example", "c.example", "d.example"}

        trainer = GraphSAGETrainer(config=GraphSAGEConfig(seed=11))
        trained = trainer.train(training_samples, epochs=2)

        cold_start_graph = _graph("x-never-seen.example", "10.0.0.99")
        assert "x-never-seen.example" not in training_hostnames

        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=11), model=trained.model)
        result = service.embed(cold_start_graph, reference_time=REFERENCE_TIME)

        assert result.target_node_id == "domain:x-never-seen.example"
        assert len(result.embedding) == GraphSAGEConfig().embedding_dimension
        assert all(isinstance(v, float) for v in result.embedding)
        assert not any(v != v for v in result.embedding)  # no NaN (x != x is only true for NaN)

    def test_no_training_time_lookup_table_exists_for_target_nodes(self) -> None:
        """A structural guard: GraphSAGE's weights are aggregation
        functions, not a per-node embedding table — there is nothing in the
        model keyed by node ID at all."""
        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig())
        parameter_names = [name for name, _ in model.named_parameters()]

        assert not any("node" in name.lower() and "id" in name.lower() for name in parameter_names)

    def test_two_structurally_different_unseen_domains_get_different_embeddings(self) -> None:
        """Cold-start inference is a genuine function of graph *structure*
        — two unseen domains with meaningfully different neighbourhoods
        (one vs. several resolved IPs) should not collapse to the same
        representation. Two unseen domains with the *same* structure (same
        neighbour count, same label shape) are expected to embed
        identically — this project's feature schema deliberately excludes
        raw hostname/IP identity (see features.py's LEAKAGE POLICY on
        avoiding "encode raw IDs as arbitrary scalar features"), so
        identical structure really does mean identical features by design."""
        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=5))

        one_ip_graph = _graph("unseen-a.example", "1.1.1.1")
        many_ip_graph = InfrastructureGraph(
            nodes=[make_domain_node("unseen-b.example", is_subject=True), *[make_ip_node(f"3.3.3.{i}") for i in range(5)]],
            edges=[make_edge("domain:unseen-b.example", f"ip:3.3.3.{i}", EdgeType.RESOLVES_TO) for i in range(5)],
        )

        result_a = service.embed(one_ip_graph, reference_time=REFERENCE_TIME)
        result_b = service.embed(many_ip_graph, reference_time=REFERENCE_TIME)

        assert result_a.embedding != result_b.embedding


class TestSparseGraph:
    """Part 13 — many neighbours / one neighbour / zero neighbours, none of
    which may crash, and graph_context_strength must correctly reflect
    which case actually happened."""

    def test_target_with_many_neighbours(self) -> None:
        subject = make_domain_node("popular.example", is_subject=True)
        ips = [make_ip_node(f"10.1.0.{i}") for i in range(25)]
        edges = [make_edge("domain:popular.example", f"ip:10.1.0.{i}", EdgeType.RESOLVES_TO) for i in range(25)]
        graph = InfrastructureGraph(nodes=[subject, *ips], edges=edges)

        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=3, fanout_per_layer=(5, 5)))
        result = service.embed(graph, reference_time=REFERENCE_TIME)

        assert len(result.embedding) == GraphSAGEConfig().embedding_dimension
        assert result.metadata["node_count"] == 26

    def test_target_with_one_neighbour(self) -> None:
        graph = _graph("modest.example", "1.2.3.4")

        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=3))
        result = service.embed(graph, reference_time=REFERENCE_TIME)

        assert len(result.embedding) == GraphSAGEConfig().embedding_dimension
        assert result.metadata["node_count"] == 2

    def test_target_with_zero_neighbours(self) -> None:
        graph = InfrastructureGraph(nodes=[make_domain_node("alone.example", is_subject=True)], edges=[])

        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=3))
        result = service.embed(graph, reference_time=REFERENCE_TIME)

        assert len(result.embedding) == GraphSAGEConfig().embedding_dimension
        assert result.metadata["node_count"] == 1
        assert result.metadata["edge_count"] == 0

    def test_graph_context_strength_increases_with_more_evidence(self) -> None:
        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=3))

        sparse_graph = InfrastructureGraph(nodes=[make_domain_node("alone.example", is_subject=True)], edges=[])
        richer_graph = InfrastructureGraph(
            nodes=[make_domain_node("popular.example", is_subject=True), *[make_ip_node(f"10.2.0.{i}") for i in range(6)]],
            edges=[make_edge("domain:popular.example", f"ip:10.2.0.{i}", EdgeType.RESOLVES_TO) for i in range(6)],
        )

        sparse_result = service.embed(sparse_graph, reference_time=REFERENCE_TIME)
        rich_result = service.embed(richer_graph, reference_time=REFERENCE_TIME)

        assert sparse_result.graph_context_strength == 0.0
        assert rich_result.graph_context_strength > sparse_result.graph_context_strength

    def test_no_neighbours_are_ever_invented(self) -> None:
        """The sparse-graph tests above prove no crash; this proves the
        *reported* structure matches what was actually given — nothing
        silently padded in to make a sparse case look richer."""
        graph = InfrastructureGraph(nodes=[make_domain_node("alone.example", is_subject=True)], edges=[])

        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=3))
        result = service.embed(graph, reference_time=REFERENCE_TIME)

        assert result.metadata["node_count"] == 1
        assert result.metadata["edge_count"] == 0


class TestOptionalModelParameter:
    def test_embed_constructs_a_default_model_when_none_is_supplied(self) -> None:
        service = GraphSAGEInferenceService()
        result = service.embed(_graph("no-model-supplied.example", "1.1.1.1"), reference_time=REFERENCE_TIME)
        assert len(result.embedding) > 0

    def test_per_call_model_override_is_used_over_the_default(self) -> None:
        seed_everything(77)
        override_model = GraphSAGE(GraphSAGEConfig(seed=77, embedding_dimension=4))

        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=1, embedding_dimension=16))
        result = service.embed(_graph("override.example", "1.1.1.1"), reference_time=REFERENCE_TIME, model=override_model)

        assert len(result.embedding) == 4


class TestReproducibility:
    def test_repeated_inference_on_the_same_graph_is_deterministic(self) -> None:
        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=9))
        graph = _graph("stable.example", "1.2.3.4")

        first = service.embed(graph, reference_time=REFERENCE_TIME)
        second = service.embed(graph, reference_time=REFERENCE_TIME)

        assert first.embedding == second.embedding
