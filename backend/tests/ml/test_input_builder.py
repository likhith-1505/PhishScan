from __future__ import annotations

import pytest
import torch

from domain.infrastructure.models import InfrastructureGraph
from ml.graphsage.errors import GraphSAGEError
from ml.graphsage.features import NODE_DENSE_FEATURE_DIM, GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from tests.ml.conftest import REFERENCE_TIME


class TestGraphSAGEInputBuilder:
    def test_x_has_the_expected_shape(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)
        built = GraphSAGEInputBuilder().build(encoded)

        assert built.x.shape == (3, NODE_DENSE_FEATURE_DIM)
        assert built.x.dtype == torch.float32

    def test_edge_index_has_the_expected_shape_and_dtype(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)
        built = GraphSAGEInputBuilder().build(encoded)

        assert built.edge_index.shape == (2, 2)
        assert built.edge_index.dtype == torch.int64
        assert built.edge_type.shape == (2,)
        assert built.edge_type.dtype == torch.int64

    def test_bucket_tensors_have_one_entry_per_node(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)
        built = GraphSAGEInputBuilder().build(encoded)

        assert built.asn_bucket.shape == (3,)
        assert built.asn_org_bucket.shape == (3,)
        assert built.registrar_bucket.shape == (3,)
        assert built.issuer_bucket.shape == (3,)

    def test_zero_edge_graph_produces_correctly_shaped_empty_tensors(self, isolated_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(isolated_graph, REFERENCE_TIME)
        built = GraphSAGEInputBuilder().build(encoded)

        assert built.edge_index.shape == (2, 0)
        assert built.edge_type.shape == (0,)
        assert built.num_edges == 0
        assert built.num_nodes == 1

    def test_target_index_and_node_ids_are_preserved(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)
        built = GraphSAGEInputBuilder().build(encoded)

        assert built.node_ids == encoded.node_ids
        assert built.target_index == encoded.target_index
        assert built.node_ids[built.target_index] == "domain:example.com"

    def test_empty_encoded_graph_raises(self) -> None:
        from ml.graphsage.features import EncodedGraph, GraphEncodingContext

        empty = EncodedGraph(
            node_ids=(),
            features=(),
            edges=(),
            target_index=0,
            reference_time=REFERENCE_TIME,
            context=GraphEncodingContext(node_count=0, edge_count=0),
        )

        with pytest.raises(GraphSAGEError):
            GraphSAGEInputBuilder().build(empty)
