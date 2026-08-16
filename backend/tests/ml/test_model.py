from __future__ import annotations

import torch

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGE, GraphSAGEConfig
from ml.graphsage.seeding import seed_everything
from tests.ml.conftest import (
    REFERENCE_TIME,
    make_asn_node,
    make_domain_node,
    make_edge,
    make_ip_node,
)


def _build_input(graph: InfrastructureGraph):
    encoded = GraphFeatureEncoder().encode_graph(graph, REFERENCE_TIME)
    return GraphSAGEInputBuilder().build(encoded)


class TestGraphSAGEShape:
    def test_embed_target_returns_a_vector_of_the_configured_dimension(self, simple_graph: InfrastructureGraph) -> None:
        seed_everything(1)
        config = GraphSAGEConfig(embedding_dimension=24)
        model = GraphSAGE(config)
        model.eval()

        graph_input = _build_input(simple_graph)
        with torch.no_grad():
            embedding = model.embed_target(graph_input)

        assert embedding.shape == (24,)

    def test_forward_returns_one_embedding_per_node(self, simple_graph: InfrastructureGraph) -> None:
        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig(embedding_dimension=8))
        model.eval()

        graph_input = _build_input(simple_graph)
        with torch.no_grad():
            embeddings = model.forward(graph_input)

        assert embeddings.shape == (3, 8)

    def test_runs_on_cpu_only_with_no_cuda_dependency(self, simple_graph: InfrastructureGraph) -> None:
        """CUDA is never required — every tensor here is explicitly CPU,
        whether or not this machine happens to have a GPU available."""
        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig())
        for param in model.parameters():
            assert param.device.type == "cpu"

        graph_input = _build_input(simple_graph)
        assert graph_input.x.device.type == "cpu"
        with torch.no_grad():
            embedding = model.embed_target(graph_input)
        assert embedding.device.type == "cpu"

    def test_configurable_number_of_layers(self, simple_graph: InfrastructureGraph) -> None:
        seed_everything(1)
        config = GraphSAGEConfig(num_layers=3, fanout_per_layer=(5, 5, 5))
        model = GraphSAGE(config)
        assert len(model.layers) == 3

        model.eval()
        graph_input = _build_input(simple_graph)
        with torch.no_grad():
            embedding = model.embed_target(graph_input)
        assert embedding.shape == (config.embedding_dimension,)


class TestZeroAndSparseNeighbourhoods:
    def test_zero_neighbour_target_does_not_crash(self, isolated_graph: InfrastructureGraph) -> None:
        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig())
        model.eval()

        graph_input = _build_input(isolated_graph)
        with torch.no_grad():
            embedding = model.embed_target(graph_input)

        assert embedding.shape == (GraphSAGEConfig().embedding_dimension,)
        assert not torch.isnan(embedding).any()
        assert not torch.isinf(embedding).any()

    def test_many_neighbours_does_not_crash(self) -> None:
        subject = make_domain_node("popular.example", is_subject=True)
        ips = [make_ip_node(f"10.0.0.{i}") for i in range(30)]
        edges = [make_edge("domain:popular.example", f"ip:10.0.0.{i}", EdgeType.RESOLVES_TO) for i in range(30)]
        graph = InfrastructureGraph(nodes=[subject, *ips], edges=edges)

        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig(fanout_per_layer=(5, 5)))
        model.eval()

        graph_input = _build_input(graph)
        with torch.no_grad():
            embedding = model.embed_target(graph_input)

        assert not torch.isnan(embedding).any()


class TestPermutationInvariance:
    def test_reordering_neighbour_edges_does_not_change_the_embedding(self) -> None:
        """Mean aggregation over a node's neighbourhood must be
        order-independent — the defining property of a valid *set*
        aggregator (see model.py's TypedSAGEConv docstring)."""
        subject = make_domain_node("example.com", is_subject=True)
        ip_a = make_ip_node("1.1.1.1")
        ip_b = make_ip_node("2.2.2.2")
        asn = make_asn_node("AS1")

        edge_ab = make_edge("domain:example.com", "ip:1.1.1.1", EdgeType.RESOLVES_TO, edge_id="e1")
        edge_ba = make_edge("domain:example.com", "ip:2.2.2.2", EdgeType.RESOLVES_TO, edge_id="e2")

        graph_order_1 = InfrastructureGraph(nodes=[subject, ip_a, ip_b, asn], edges=[edge_ab, edge_ba])
        graph_order_2 = InfrastructureGraph(nodes=[subject, ip_b, ip_a, asn], edges=[edge_ba, edge_ab])

        seed_everything(99)
        model_1 = GraphSAGE(GraphSAGEConfig())
        model_1.eval()
        embedding_1 = model_1.embed_target(_build_input(graph_order_1), sample=False)

        seed_everything(99)
        model_2 = GraphSAGE(GraphSAGEConfig())
        model_2.eval()
        embedding_2 = model_2.embed_target(_build_input(graph_order_2), sample=False)

        assert torch.allclose(embedding_1, embedding_2, atol=1e-6)
