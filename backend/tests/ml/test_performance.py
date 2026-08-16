"""Part 17 — CPU timing measurements.

These are *measurements*, not performance assertions with a pass/fail
threshold — CI hardware varies too much for a hard latency budget to be
meaningful here. Each test prints its timing (visible with `pytest -s`) and
only asserts the pipeline completes and produces correctly-shaped output.
Numbers observed during development are recorded in `backend/README.md`'s
GraphSAGE section rather than hard-coded into an assertion here.
"""

from __future__ import annotations

import time

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.inference import GraphSAGEInferenceService
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGEConfig
from tests.ml.conftest import REFERENCE_TIME, make_domain_node, make_edge, make_ip_node


def _sparse_graph() -> InfrastructureGraph:
    """A typical single-investigation graph: a handful of nodes."""
    return InfrastructureGraph(
        nodes=[make_domain_node("example.com", is_subject=True), make_ip_node("1.2.3.4")],
        edges=[make_edge("domain:example.com", "ip:1.2.3.4", EdgeType.RESOLVES_TO)],
    )


def _medium_graph(node_count: int = 200) -> InfrastructureGraph:
    """Larger than any single investigation would realistically produce
    today — a stress case, not a realistic one."""
    subject = make_domain_node("popular.example", is_subject=True)
    ips = [make_ip_node(f"10.{i // 250}.{i % 250}.1") for i in range(node_count)]
    edges = [make_edge("domain:popular.example", ip.id, EdgeType.RESOLVES_TO) for ip in ips]
    return InfrastructureGraph(nodes=[subject, *ips], edges=edges)


class TestCPUTimings:
    def test_feature_construction_and_conversion_timing_tiny_graph(self) -> None:
        graph = _sparse_graph()
        encoder = GraphFeatureEncoder()
        builder = GraphSAGEInputBuilder()

        started = time.perf_counter()
        encoded = encoder.encode_graph(graph, REFERENCE_TIME)
        encode_ms = (time.perf_counter() - started) * 1000

        started = time.perf_counter()
        built = builder.build(encoded)
        build_ms = (time.perf_counter() - started) * 1000

        print(f"\n[tiny graph, {built.num_nodes} nodes] encode={encode_ms:.3f}ms build={build_ms:.3f}ms")
        assert built.num_nodes == 2

    def test_feature_construction_and_conversion_timing_medium_graph(self) -> None:
        graph = _medium_graph(200)
        encoder = GraphFeatureEncoder()
        builder = GraphSAGEInputBuilder()

        started = time.perf_counter()
        encoded = encoder.encode_graph(graph, REFERENCE_TIME)
        encode_ms = (time.perf_counter() - started) * 1000

        started = time.perf_counter()
        built = builder.build(encoded)
        build_ms = (time.perf_counter() - started) * 1000

        print(f"\n[medium graph, {built.num_nodes} nodes] encode={encode_ms:.3f}ms build={build_ms:.3f}ms")
        assert built.num_nodes == 201

    def test_inference_latency_tiny_graph(self) -> None:
        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=1))
        graph = _sparse_graph()

        started = time.perf_counter()
        result = service.embed(graph, reference_time=REFERENCE_TIME)
        elapsed_ms = (time.perf_counter() - started) * 1000

        print(f"\n[tiny graph inference] embedding_dim={len(result.embedding)} latency={elapsed_ms:.3f}ms")
        assert len(result.embedding) == GraphSAGEConfig().embedding_dimension

    def test_inference_latency_medium_graph(self) -> None:
        service = GraphSAGEInferenceService(config=GraphSAGEConfig(seed=1))
        graph = _medium_graph(200)

        started = time.perf_counter()
        result = service.embed(graph, reference_time=REFERENCE_TIME)
        elapsed_ms = (time.perf_counter() - started) * 1000

        print(f"\n[medium graph inference] embedding_dim={len(result.embedding)} latency={elapsed_ms:.3f}ms")
        assert len(result.embedding) == GraphSAGEConfig().embedding_dimension
