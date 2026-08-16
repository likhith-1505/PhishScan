from __future__ import annotations

from datetime import UTC, datetime

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.dataset.labels import Label
from ml.dataset.types import GraphSample, NormalizedSample, TemporalConfidence
from services.investigation.url_normalization import normalize_url
from tests.ml.conftest import REFERENCE_TIME, make_domain_node, make_edge, make_ip_node

__all__ = ["REFERENCE_TIME", "make_graph_sample", "make_normalized_sample", "trivial_graph"]


def trivial_graph(hostname: str, *, first_seen: datetime = REFERENCE_TIME) -> InfrastructureGraph:
    return InfrastructureGraph(nodes=[make_domain_node(hostname, is_subject=True, first_seen=first_seen)], edges=[])


def graph_with_one_ip(hostname: str, ip: str, *, first_seen: datetime = REFERENCE_TIME) -> InfrastructureGraph:
    domain_id = f"domain:{hostname}"
    ip_id = f"ip:{ip}"
    return InfrastructureGraph(
        nodes=[
            make_domain_node(hostname, is_subject=True, first_seen=first_seen),
            make_ip_node(ip, first_seen=first_seen),
        ],
        edges=[make_edge(domain_id, ip_id, EdgeType.RESOLVES_TO, first_seen=first_seen)],
    )


def make_graph_sample(
    *,
    sample_id: str = "sample-1",
    target_domain: str = "example.com",
    reference_time: datetime = REFERENCE_TIME,
    label: Label = Label.LEGITIMATE,
    graph: InfrastructureGraph | None = None,
    source: str = "synthetic",
    source_id: str | None = None,
    reference_time_confidence: TemporalConfidence = TemporalConfidence.SOURCE_TIMESTAMP,
) -> GraphSample:
    return GraphSample(
        sample_id=sample_id,
        target_domain=target_domain,
        reference_time=reference_time,
        reference_time_confidence=reference_time_confidence,
        label=label,
        graph=graph if graph is not None else trivial_graph(target_domain, first_seen=reference_time),
        source=source,
        source_id=source_id,
    )


def make_normalized_sample(
    *,
    sample_id: str = "sample-1",
    url: str = "https://example.com",
    reference_time: datetime = REFERENCE_TIME,
    label: Label = Label.LEGITIMATE,
    source: str = "synthetic",
    source_id: str | None = None,
    reference_time_confidence: TemporalConfidence = TemporalConfidence.SOURCE_TIMESTAMP,
) -> NormalizedSample:
    normalized_url = normalize_url(url)
    return NormalizedSample(
        sample_id=sample_id,
        source=source,
        source_id=source_id,
        normalized_url=normalized_url,
        target_domain=normalized_url.hostname,
        label=label,
        reference_time=reference_time,
        reference_time_confidence=reference_time_confidence,
        observed_at=reference_time,
        collected_at=reference_time,
    )


def utc(year: int, month: int, day: int) -> datetime:
    return datetime(year, month, day, tzinfo=UTC)
