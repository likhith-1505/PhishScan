"""The graph branch must actually use the graph.

The bug this exists to prevent was silent and paper-invalidating. `TypedSAGEConv`
is a `MessagePassing` module using PyG's default `flow="source_to_target"`, so a
node only receives messages along edges that *point at* it. Every relationship
`GraphBuilder` creates involving the investigation's subject points away from
it — `subject -> ip`, `subject -> registrar`, `subject -> nameserver`,
`subject -> certificate`, `subject -> sibling`. The subject's message-passing
in-degree was therefore zero at every layer depth, and `embed_target` returned a
pure function of the subject node's own feature vector.

Nothing failed. The model trained, converged, and produced plausible metrics
while being an MLP over the target's own hostname features. A graph-vs-semantic
modality comparison built on it would have reported the graph modality's score
without the graph modality ever having read the graph.

The property these tests pin is the one `TypedSAGEConv`'s own docstring already
claims — "for every node, combine its own features with an aggregation of its
neighbours' features" — asserted for the node that matters.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
import torch

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureEdge, InfrastructureGraph, InfrastructureNode
from domain.infrastructure.provenance import EvidenceProvenance, EvidenceSource
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGE, GraphSAGEConfig
from ml.graphsage.seeding import seed_everything
from providers.source import EnrichmentSource

_T = datetime(2026, 1, 1, tzinfo=UTC)
_PAST = _T - timedelta(days=365)
_PROVENANCE = EvidenceProvenance.from_source(
    EvidenceSource.DNS, EnrichmentSource(provider="dns_resolver", retrieved_at=_T)
)


def _subject() -> InfrastructureNode:
    return InfrastructureNode(
        id="domain:t.test",
        type=NodeType.DOMAIN,
        label="t.test",
        is_subject=True,
        first_seen=_PAST,
        provenance=_PROVENANCE,
        metadata={"canonical_domain": "t.test"},
    )


def _certificate_graph(issuer: str, *, self_signed: bool, san_count: int) -> InfrastructureGraph:
    """A subject and one certificate. The subject's own features are identical
    across calls; only the neighbour differs."""
    certificate = InfrastructureNode(
        id="certificate:c",
        type=NodeType.TLS_CERTIFICATE,
        label=issuer,
        first_seen=_PAST,
        provenance=_PROVENANCE,
        metadata={
            "issuer": issuer,
            "san_names": ["x"] * san_count,
            "issued_at": _PAST.isoformat(),
            "expires_at": (_PAST + timedelta(days=90)).isoformat(),
            "is_self_signed": self_signed,
        },
    )
    edge = InfrastructureEdge(
        id="e1",
        source="domain:t.test",
        target="certificate:c",
        type=EdgeType.PRESENTS_CERT,
        first_seen=_PAST,
        provenance=_PROVENANCE,
    )
    return InfrastructureGraph(nodes=[_subject(), certificate], edges=[edge])


def _embed(graph: InfrastructureGraph) -> torch.Tensor:
    seed_everything(7)
    model = GraphSAGE(GraphSAGEConfig())
    model.eval()
    built = GraphSAGEInputBuilder().build(GraphFeatureEncoder().encode_graph(graph, _T))
    with torch.no_grad():
        return model.embed_target(built)


class TestTheTargetEmbeddingDependsOnItsNeighbourhood:
    def test_a_different_certificate_neighbour_changes_the_target_embedding(self) -> None:
        """The exact reproduction. Both graphs have byte-identical subject
        nodes; only the certificate differs. Before the fix these produced
        bit-identical embeddings (max abs difference 0.0)."""
        benign = _embed(_certificate_graph("GOOD-CA", self_signed=False, san_count=1))
        hostile = _embed(_certificate_graph("EVIL-CA", self_signed=True, san_count=40))

        assert not torch.equal(benign, hostile)
        assert float((benign - hostile).abs().max()) > 0.0

    def test_the_subjects_own_features_are_genuinely_identical(self) -> None:
        """Guards the test above: if the subject's own vector differed, the
        embeddings could differ without any message having been passed."""
        a = GraphSAGEInputBuilder().build(
            GraphFeatureEncoder().encode_graph(
                _certificate_graph("GOOD-CA", self_signed=False, san_count=1), _T
            )
        )
        b = GraphSAGEInputBuilder().build(
            GraphFeatureEncoder().encode_graph(
                _certificate_graph("EVIL-CA", self_signed=True, san_count=40), _T
            )
        )
        assert a.target_index == b.target_index == 0
        assert torch.equal(a.x[a.target_index], b.x[b.target_index])
        assert a.issuer_bucket[0] == b.issuer_bucket[0]
        # ...and the neighbour really is different, or the test proves nothing.
        assert not torch.equal(a.x[1], b.x[1])

    def test_adding_a_neighbour_changes_the_target_embedding(self) -> None:
        alone = InfrastructureGraph(nodes=[_subject()], edges=[])
        with_neighbour = _certificate_graph("GOOD-CA", self_signed=False, san_count=1)

        assert not torch.equal(_embed(alone), _embed(with_neighbour))


class TestEveryRelationshipIsBidirectionalForMessagePassing:
    @pytest.mark.parametrize(
        "edge_type",
        [
            EdgeType.RESOLVES_TO,
            EdgeType.PRESENTS_CERT,
            EdgeType.REGISTERED_WITH,
            EdgeType.DELEGATED_TO,
            EdgeType.OBSERVED_IN_CT,
            EdgeType.STRUCTURALLY_IDENTICAL_TO,
        ],
    )
    def test_the_subject_receives_along_every_relationship_it_originates(
        self, edge_type: EdgeType
    ) -> None:
        """Every one of these points *away* from the subject in the product
        graph, so every one of them was invisible to it before the fix."""
        neighbour = InfrastructureNode(
            id="ip:203.0.113.9",
            type=NodeType.IP,
            label="203.0.113.9",
            first_seen=_PAST,
            provenance=_PROVENANCE,
            metadata={"address": "203.0.113.9"},
        )
        edge = InfrastructureEdge(
            id="e1",
            source="domain:t.test",
            target=neighbour.id,
            type=edge_type,
            first_seen=_PAST,
            provenance=_PROVENANCE,
        )
        graph = InfrastructureGraph(nodes=[_subject(), neighbour], edges=[edge])
        built = GraphSAGEInputBuilder().build(GraphFeatureEncoder().encode_graph(graph, _T))

        target = built.target_index
        incoming = [i for i, node in enumerate(built.edge_index[1].tolist()) if node == target]
        assert incoming, f"subject receives nothing along {edge_type.value}"

    def test_a_zero_neighbour_graph_still_builds(self) -> None:
        built = GraphSAGEInputBuilder().build(
            GraphFeatureEncoder().encode_graph(
                InfrastructureGraph(nodes=[_subject()], edges=[]), _T
            )
        )
        assert built.num_edges == 0
        assert built.edge_index.shape == (2, 0)

    def test_no_self_loops_are_introduced(self) -> None:
        graph = _certificate_graph("GOOD-CA", self_signed=False, san_count=1)
        built = GraphSAGEInputBuilder().build(GraphFeatureEncoder().encode_graph(graph, _T))
        sources = built.edge_index[0].tolist()
        targets = built.edge_index[1].tolist()
        assert all(s != t for s, t in zip(sources, targets, strict=True))

    def test_future_edges_are_still_excluded_after_the_direction_fix(self) -> None:
        """The fix must not reintroduce a temporally-filtered edge in reverse."""
        future_neighbour = InfrastructureNode(
            id="ip:198.51.100.7",
            type=NodeType.IP,
            label="198.51.100.7",
            first_seen=_T + timedelta(days=30),
            provenance=_PROVENANCE,
            metadata={"address": "198.51.100.7"},
        )
        edge = InfrastructureEdge(
            id="e-future",
            source="domain:t.test",
            target=future_neighbour.id,
            type=EdgeType.RESOLVES_TO,
            first_seen=_T + timedelta(days=30),
            provenance=_PROVENANCE,
        )
        graph = InfrastructureGraph(nodes=[_subject(), future_neighbour], edges=[edge])
        built = GraphSAGEInputBuilder().build(GraphFeatureEncoder().encode_graph(graph, _T))

        assert built.num_nodes == 1
        assert built.num_edges == 0
