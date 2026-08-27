from __future__ import annotations

import pytest

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureGraph, InfrastructureNode
from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.features import (
    NODE_DENSE_FEATURE_DIM,
    NODE_DENSE_FEATURE_NAMES,
    GraphFeatureEncoder,
)
from tests.conftest import TEST_PROVENANCE
from tests.ml.conftest import (
    EARLIER,
    FUTURE,
    REFERENCE_TIME,
    make_asn_node,
    make_domain_node,
    make_edge,
    make_ip_node,
)


class TestFeatureShapeAndType:
    def test_every_node_gets_a_fixed_width_dense_vector(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)

        assert len(NODE_DENSE_FEATURE_NAMES) == NODE_DENSE_FEATURE_DIM
        for feature in encoded.features:
            assert len(feature.dense) == NODE_DENSE_FEATURE_DIM

    def test_dense_features_are_plain_floats(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)

        for feature in encoded.features:
            for value in feature.dense:
                assert isinstance(value, float)

    def test_bucket_indices_are_within_configured_range(self, simple_graph: InfrastructureGraph) -> None:
        encoder = GraphFeatureEncoder(hash_buckets=64)
        encoded = encoder.encode_graph(simple_graph, REFERENCE_TIME)

        for feature in encoded.features:
            assert 0 <= feature.asn_bucket < 64
            assert 0 <= feature.asn_org_bucket < 64
            assert 0 <= feature.registrar_bucket < 64
            assert 0 <= feature.issuer_bucket < 64

    def test_encoding_is_deterministic(self, simple_graph: InfrastructureGraph) -> None:
        encoder = GraphFeatureEncoder()
        first = encoder.encode_graph(simple_graph, REFERENCE_TIME)
        second = encoder.encode_graph(simple_graph, REFERENCE_TIME)

        assert first.features == second.features
        assert first.node_ids == second.node_ids


class TestNodeTypeHandling:
    def test_node_type_onehot_is_set_correctly(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)
        names = list(NODE_DENSE_FEATURE_NAMES)

        for feature in encoded.features:
            expected_slot = names.index(f"node_type_{feature.node_type.value}")
            for i, name in enumerate(names):
                if name.startswith("node_type_"):
                    assert feature.dense[i] == (1.0 if i == expected_slot else 0.0)

    def test_all_six_core_node_types_are_encodable(self) -> None:
        graph = InfrastructureGraph(
            nodes=[
                make_domain_node("example.com", is_subject=True),
                make_ip_node("1.2.3.4"),
                make_asn_node("AS123"),
                InfrastructureNode(provenance=TEST_PROVENANCE, 
                    id="registrar:x", type=NodeType.REGISTRAR, label="Example Registrar", first_seen=REFERENCE_TIME
                ),
                InfrastructureNode(provenance=TEST_PROVENANCE, 
                    id="nameserver:ns1.example.com", type=NodeType.NAMESERVER, label="ns1.example.com", first_seen=REFERENCE_TIME
                ),
                InfrastructureNode(provenance=TEST_PROVENANCE, 
                    id="certificate:x",
                    type=NodeType.TLS_CERTIFICATE,
                    label="Let's Encrypt",
                    first_seen=REFERENCE_TIME,
                    metadata={
                        "issuer": "Let's Encrypt",
                        "san_names": ["example.com"],
                        "issued_at": EARLIER.isoformat(),
                        "expires_at": REFERENCE_TIME.isoformat(),
                        "is_self_signed": False,
                    },
                ),
            ],
            edges=[],
        )

        encoded = GraphFeatureEncoder().encode_graph(graph, REFERENCE_TIME)

        assert {f.node_type for f in encoded.features} == {
            NodeType.DOMAIN,
            NodeType.IP,
            NodeType.ASN,
            NodeType.REGISTRAR,
            NodeType.NAMESERVER,
            NodeType.TLS_CERTIFICATE,
        }

    def test_is_subject_flag_is_set_only_for_the_target(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)
        is_subject_index = list(NODE_DENSE_FEATURE_NAMES).index("is_subject")

        subject_features = [f for f in encoded.features if f.dense[is_subject_index] == 1.0]
        assert len(subject_features) == 1
        assert subject_features[0].node_id == encoded.node_ids[encoded.target_index]


class TestEdgeTypeHandling:
    def test_edges_reference_valid_node_indices(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)

        for edge in encoded.edges:
            assert 0 <= edge.source_index < len(encoded.node_ids)
            assert 0 <= edge.target_index < len(encoded.node_ids)

    def test_edge_types_are_preserved(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)

        assert {e.edge_type for e in encoded.edges} == {EdgeType.RESOLVES_TO, EdgeType.ANNOUNCED_BY}


class TestGraphConversion:
    def test_target_index_points_at_the_subject_node(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)

        assert encoded.node_ids[encoded.target_index] == "domain:example.com"

    def test_context_reports_visible_node_and_edge_counts(self, simple_graph: InfrastructureGraph) -> None:
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)

        assert encoded.context.node_count == 3
        assert encoded.context.edge_count == 2


class TestInvalidGraphInput:
    def test_empty_graph_raises(self) -> None:
        graph = InfrastructureGraph(nodes=[], edges=[])

        with pytest.raises(GraphSAGEError) as exc_info:
            GraphFeatureEncoder().encode_graph(graph, REFERENCE_TIME)
        assert exc_info.value.code == GraphSAGEErrorCode.EMPTY_GRAPH

    def test_graph_with_no_subject_node_raises(self) -> None:
        graph = InfrastructureGraph(nodes=[make_ip_node("1.2.3.4")], edges=[])

        with pytest.raises(GraphSAGEError) as exc_info:
            GraphFeatureEncoder().encode_graph(graph, REFERENCE_TIME)
        assert exc_info.value.code == GraphSAGEErrorCode.TARGET_NOT_IN_GRAPH

    def test_graph_where_only_the_subject_is_visible_at_reference_time_raises(self) -> None:
        """The subject exists, but only in the future relative to reference_time."""
        graph = InfrastructureGraph(
            nodes=[make_domain_node("example.com", is_subject=True, first_seen=FUTURE)], edges=[]
        )

        with pytest.raises(GraphSAGEError) as exc_info:
            GraphFeatureEncoder().encode_graph(graph, REFERENCE_TIME)
        assert exc_info.value.code == GraphSAGEErrorCode.EMPTY_GRAPH


class TestTemporalFilteringBasics:
    def test_unknown_first_seen_is_excluded_from_a_historical_encoding(self) -> None:
        """An entity with no observation date cannot be shown to have existed
        at `reference_time`, so it is excluded rather than admitted into the
        reconstruction. This assertion is inverted from what it was: the
        encoder used to include unknown-time entities, which made "we do not
        know when this was seen" mean "it was present at every instant in
        history". See features.py's TEMPORAL FILTERING section."""
        graph = InfrastructureGraph(
            nodes=[
                make_domain_node("example.com", is_subject=True),
                InfrastructureNode(provenance=TEST_PROVENANCE,
                    id="ip:1.2.3.4", type=NodeType.IP, label="1.2.3.4", first_seen=None, metadata={"address": "1.2.3.4"}
                ),
            ],
            edges=[make_edge("domain:example.com", "ip:1.2.3.4", EdgeType.RESOLVES_TO, first_seen=None)],
        )

        encoded = GraphFeatureEncoder().encode_graph(graph, REFERENCE_TIME)

        # Only the subject survives; it carries a known first_seen.
        assert list(encoded.node_ids) == ["domain:example.com"]
        assert encoded.excluded_node_count == 1
        assert encoded.excluded_edge_count == 1

    def test_a_node_first_seen_after_reference_time_is_excluded(self) -> None:
        graph = InfrastructureGraph(
            nodes=[
                make_domain_node("example.com", is_subject=True),
                make_ip_node("1.2.3.4", first_seen=FUTURE),
            ],
            edges=[make_edge("domain:example.com", "ip:1.2.3.4", EdgeType.RESOLVES_TO, first_seen=FUTURE)],
        )

        encoded = GraphFeatureEncoder().encode_graph(graph, REFERENCE_TIME)

        assert len(encoded.node_ids) == 1
        assert encoded.excluded_node_count == 1
        assert encoded.excluded_edge_count == 1
