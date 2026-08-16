"""Explicit leakage-prevention tests — see `ml/graphsage/features.py`'s
LEAKAGE POLICY section for the full policy this locks in.

This is the "research-critical requirement" the milestone spec calls out:
these tests exist specifically to catch a future change that accidentally
starts reading `severity` (or anything else label-derived) back into
GraphSAGE's features.
"""

from __future__ import annotations

import inspect

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.enums import SignalSeverity
from ml.graphsage.features import NODE_DENSE_FEATURE_NAMES, GraphFeatureEncoder
from tests.ml.conftest import REFERENCE_TIME, make_domain_node, make_edge


class TestSeverityIsNeverAFeature:
    def test_two_graphs_identical_except_subject_severity_encode_identically(self) -> None:
        """Subject severity reflects the *fusion verdict* — the single
        clearest leakage vector this milestone's spec calls out by name."""
        low_severity_subject = make_domain_node("example.com", is_subject=True).model_copy(
            update={"severity": SignalSeverity.LOW}
        )
        critical_severity_subject = make_domain_node("example.com", is_subject=True).model_copy(
            update={"severity": SignalSeverity.CRITICAL}
        )

        graph_a = InfrastructureGraph(nodes=[low_severity_subject], edges=[])
        graph_b = InfrastructureGraph(nodes=[critical_severity_subject], edges=[])

        encoder = GraphFeatureEncoder()
        encoded_a = encoder.encode_graph(graph_a, REFERENCE_TIME)
        encoded_b = encoder.encode_graph(graph_b, REFERENCE_TIME)

        assert encoded_a.features == encoded_b.features

    def test_two_graphs_identical_except_sibling_severity_encode_identically(self) -> None:
        """Sibling severity is a hard-coded heuristic marker set by
        GraphBuilder, not an organic infrastructure signal — excluded with
        no per-type exception, same as the subject node."""
        subject = make_domain_node("example.com", is_subject=True)
        suspicious_sibling = make_domain_node("sibling.example").model_copy(
            update={"id": "domain:sibling.example", "severity": SignalSeverity.SUSPICIOUS}
        )
        info_sibling = make_domain_node("sibling.example").model_copy(
            update={"id": "domain:sibling.example", "severity": SignalSeverity.INFO}
        )

        graph_a = InfrastructureGraph(nodes=[subject, suspicious_sibling], edges=[])
        graph_b = InfrastructureGraph(nodes=[subject, info_sibling], edges=[])

        encoder = GraphFeatureEncoder()
        encoded_a = encoder.encode_graph(graph_a, REFERENCE_TIME)
        encoded_b = encoder.encode_graph(graph_b, REFERENCE_TIME)

        assert encoded_a.features == encoded_b.features

    def test_feature_encoder_source_never_reads_the_severity_attribute(self) -> None:
        """A structural guard, not just a behavioural one: parses the
        encoder's own source and checks for a `.severity` attribute access
        anywhere in the actual code (an AST check, so mentioning "severity"
        in a docstring or comment — as this very module's LEAKAGE POLICY
        section does — doesn't trip it). Fails loudly even if some future
        change reads severity in a way that happens not to affect the two
        behavioural tests above."""
        import ast

        import ml.graphsage.features as features_module

        tree = ast.parse(inspect.getsource(features_module))
        severity_accesses = [
            node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "severity"
        ]
        assert severity_accesses == []


class TestOnlyGenuinelyAvailableInformationIsUsed:
    def test_is_self_signed_is_a_raw_observed_property_not_a_label(self) -> None:
        """Certificate self-signed-ness is read directly from certificate
        metadata (see GraphBuilder), not derived from severity — a raw
        cryptographic fact available the moment CT enrichment runs, not a
        judgment call. This test documents and locks in that distinction."""
        subject = make_domain_node("example.com", is_subject=True)
        self_signed_cert = make_domain_node("cert").model_copy(
            update={
                "id": "certificate:x",
                "type": NodeType.TLS_CERTIFICATE,
                "metadata": {"issuer": "Self-signed", "is_self_signed": True, "san_names": []},
            }
        )

        graph = InfrastructureGraph(
            nodes=[subject, self_signed_cert],
            edges=[make_edge("domain:example.com", "certificate:x", EdgeType.PRESENTS_CERT)],
        )

        encoded = GraphFeatureEncoder().encode_graph(graph, REFERENCE_TIME)
        cert_feature = next(f for f in encoded.features if f.node_id == "certificate:x")

        is_self_signed_index = list(NODE_DENSE_FEATURE_NAMES).index("is_self_signed")
        assert cert_feature.dense[is_self_signed_index] == 1.0

    def test_structural_degree_features_come_from_the_graph_not_a_lookup(self, simple_graph: InfrastructureGraph) -> None:
        """resolves_to_out_degree etc. are computed by counting edges in
        *this* graph — never from an external reputation database or
        anything resembling a suspicious-neighbour count derived from
        labels (the exact leakage example the spec calls out)."""
        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)

        out_degree_index = list(NODE_DENSE_FEATURE_NAMES).index("resolves_to_out_degree_scaled")
        subject_feature = next(f for f in encoded.features if f.node_id == "domain:example.com")
        assert subject_feature.dense[out_degree_index] > 0.0
