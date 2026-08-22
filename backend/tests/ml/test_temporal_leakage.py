"""Part 14 — the temporal leakage acceptance test.

A graph with a future edge/node (relative to `reference_time`) must
produce the exact same target representation as the same graph with that
future evidence removed entirely — proof that it had zero influence, not
just "small" influence.

See `ml/graphsage/features.py`'s TEMPORAL FILTERING section for the one
documented limitation this doesn't (and can't yet) cover: a node/edge with
an *unknown* `first_seen` is conservatively included, since `None` isn't
evidence of a future observation. Every test here uses explicit, known
timestamps specifically to stay inside what this milestone's temporal
filtering actually guarantees.
"""

from __future__ import annotations

from datetime import datetime

import torch

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureGraph, InfrastructureNode
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGE, GraphSAGEConfig
from ml.graphsage.seeding import seed_everything
from tests.conftest import TEST_PROVENANCE
from tests.ml.conftest import FUTURE, REFERENCE_TIME, make_domain_node, make_edge, make_ip_node


def _embed(graph: InfrastructureGraph, reference_time: datetime) -> torch.Tensor:
    seed_everything(2024)
    model = GraphSAGE(GraphSAGEConfig(seed=2024))
    encoded = GraphFeatureEncoder().encode_graph(graph, reference_time)
    graph_input = GraphSAGEInputBuilder().build(encoded)
    model.eval()
    with torch.no_grad():
        return model.embed_target(graph_input, sample=False)


class TestTemporalLeakage:
    def test_a_future_node_and_edge_do_not_influence_the_target_embedding(self) -> None:
        subject = make_domain_node("example.com", is_subject=True)
        present_ip = make_ip_node("1.2.3.4")
        present_edge = make_edge("domain:example.com", "ip:1.2.3.4", EdgeType.RESOLVES_TO)

        graph_without_future_evidence = InfrastructureGraph(nodes=[subject, present_ip], edges=[present_edge])

        future_ip = make_ip_node("9.9.9.9", first_seen=FUTURE)
        future_edge = make_edge(
            "domain:example.com", "ip:9.9.9.9", EdgeType.RESOLVES_TO, edge_id="future-edge", first_seen=FUTURE
        )
        graph_with_future_evidence = InfrastructureGraph(
            nodes=[subject, present_ip, future_ip], edges=[present_edge, future_edge]
        )

        embedding_without_future = _embed(graph_without_future_evidence, REFERENCE_TIME)
        embedding_with_future = _embed(graph_with_future_evidence, REFERENCE_TIME)

        assert torch.equal(embedding_without_future, embedding_with_future)

    def test_the_future_evidence_alone_would_have_changed_the_embedding(self) -> None:
        """A meaningful negative control: confirms the future IP/edge *would*
        have mattered if it weren't filtered — otherwise the test above
        could pass vacuously (e.g. if the model ignored all neighbours)."""
        subject = make_domain_node("example.com", is_subject=True)
        future_ip = make_ip_node("9.9.9.9", first_seen=FUTURE)
        future_edge = make_edge(
            "domain:example.com", "ip:9.9.9.9", EdgeType.RESOLVES_TO, edge_id="future-edge", first_seen=FUTURE
        )

        graph_without_future_evidence = InfrastructureGraph(nodes=[subject], edges=[])
        graph_with_future_evidence_visible = InfrastructureGraph(nodes=[subject, future_ip], edges=[future_edge])

        embedding_without = _embed(graph_without_future_evidence, REFERENCE_TIME)
        # Embed the *same* graph but as of a reference time *after* the future edge/node.
        embedding_if_it_had_been_visible = _embed(graph_with_future_evidence_visible, FUTURE)

        assert not torch.equal(embedding_without, embedding_if_it_had_been_visible)

    def test_a_future_sibling_domain_does_not_influence_the_target_embedding(self) -> None:
        """The same guarantee via a different edge type (STRUCTURALLY_IDENTICAL_TO)."""
        subject = make_domain_node("example.com", is_subject=True)
        present_sibling = InfrastructureNode(provenance=TEST_PROVENANCE, 
            id="domain:sibling-a.example",
            type=NodeType.DOMAIN,
            label="sibling-a.example",
            first_seen=REFERENCE_TIME,
        )
        present_edge = make_edge("domain:example.com", "domain:sibling-a.example", EdgeType.STRUCTURALLY_IDENTICAL_TO)

        graph_without_future = InfrastructureGraph(nodes=[subject, present_sibling], edges=[present_edge])

        future_sibling = InfrastructureNode(provenance=TEST_PROVENANCE, 
            id="domain:sibling-b.example",
            type=NodeType.DOMAIN,
            label="sibling-b.example",
            first_seen=FUTURE,
        )
        future_edge = make_edge(
            "domain:example.com",
            "domain:sibling-b.example",
            EdgeType.STRUCTURALLY_IDENTICAL_TO,
            edge_id="future-sibling-edge",
            first_seen=FUTURE,
        )
        graph_with_future = InfrastructureGraph(
            nodes=[subject, present_sibling, future_sibling], edges=[present_edge, future_edge]
        )

        embedding_without_future = _embed(graph_without_future, REFERENCE_TIME)
        embedding_with_future = _embed(graph_with_future, REFERENCE_TIME)

        assert torch.equal(embedding_without_future, embedding_with_future)
