"""A small, deliberately synthetic dataset for the end-to-end regression
test (`test_end_to_end.py`) — never real phishing/legitimate data. See
`ml/dataset/__init__.py`'s "REAL DATASET STATUS" note: nothing produced
from this fixture should ever be read as a real-world performance number.

Covers, in one dataset: legitimate and phishing domains, source timestamps
spread across several years (enough for a genuine chronological split),
infrastructure deliberately shared across domains that land in different
splits (for the overlap diagnostic), a few zero/near-zero-neighbour
("cold-start") domains, and one domain whose graph carries a deliberately
future-dated node/edge relative to its own `reference_time` — proving
`graph_at_time` is actually applied inside the full pipeline, not just in
`test_temporal.py`'s unit tests.
"""

from __future__ import annotations

from datetime import UTC, datetime

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.dataset.graph_provider import SyntheticGraphProvider
from ml.dataset.types import RawSample
from tests.ml.conftest import make_asn_node, make_domain_node, make_edge, make_ip_node

FUTURE_RELATIONSHIP_DOMAIN = "future-leak-check.example"


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _month(year: int, month: int) -> datetime:
    return datetime(year, month, 1, tzinfo=UTC)


def _graph_for(
    domain: str, reference_time: datetime, *, ip_count: int, shared_asn: str | None, ip_block: int
) -> InfrastructureGraph:
    """`ip_block` picks a distinct, deterministic /24-ish IP range per
    sample — deliberately never Python's built-in `hash()` (randomized
    per-process; see `ml/graphsage/features.py`'s module docstring for why
    this project never uses it for anything that needs to be stable)."""
    nodes = [make_domain_node(domain, is_subject=True, first_seen=reference_time)]
    edges = []
    for i in range(ip_count):
        ip = f"198.51.{ip_block}.{i + 1}"
        nodes.append(make_ip_node(ip, first_seen=reference_time))
        edges.append(make_edge(f"domain:{domain}", f"ip:{ip}", EdgeType.RESOLVES_TO, first_seen=reference_time))
        if shared_asn:
            if not any(n.id == f"asn:{shared_asn}" for n in nodes):
                nodes.append(make_asn_node(shared_asn, first_seen=reference_time))
            edges.append(make_edge(f"ip:{ip}", f"asn:{shared_asn}", EdgeType.ANNOUNCED_BY, first_seen=reference_time))

    if domain == FUTURE_RELATIONSHIP_DOMAIN:
        far_future = datetime(2999, 1, 1, tzinfo=UTC)
        nodes.append(make_ip_node("203.0.113.250", first_seen=far_future))
        edges.append(
            make_edge(
                f"domain:{domain}", "ip:203.0.113.250", EdgeType.RESOLVES_TO, edge_id="future-leak-edge", first_seen=far_future
            )
        )

    return InfrastructureGraph(nodes=nodes, edges=edges)


def build_synthetic_dataset() -> tuple[list[RawSample], SyntheticGraphProvider]:
    """24 samples (12 phishing, 12 legitimate) with `observed_at` spread
    from 2020-01 to 2023-12, one every other month — plenty of range for a
    chronological train/validation/test split with meaningful per-split
    counts. Returns `(raw_samples, graph_provider)` ready for
    `normalize_samples` -> `TemporalSampleBuilder`.
    """
    raw_samples: list[RawSample] = []
    graphs: dict[str, InfrastructureGraph] = {}

    shared_asns = ["AS-SHARED-1", "AS-SHARED-2"]
    month_cursor = _month(2020, 1)

    for i in range(24):
        is_phishing = i % 2 == 0
        domain = f"{'phish' if is_phishing else 'legit'}-{i:02d}.example"
        reference_time = month_cursor
        # advance ~2 months per sample
        next_month = month_cursor.month + 2
        next_year = month_cursor.year + (next_month - 1) // 12
        month_cursor = _month(next_year, ((next_month - 1) % 12) + 1)

        if i % 6 == 0:
            ip_count = 0  # cold-start: zero neighbours
        elif i % 6 == 1:
            ip_count = 1  # sparse
        else:
            ip_count = 3  # medium/dense

        shared_asn = shared_asns[i % len(shared_asns)] if ip_count > 0 else None

        raw_samples.append(
            RawSample(
                source="synthetic",
                source_id=f"synthetic-{i}",
                raw_url=f"https://{domain}",
                raw_label="phishing" if is_phishing else "legitimate",
                observed_at=reference_time,
                collected_at=reference_time,
            )
        )
        graphs[domain] = _graph_for(domain, reference_time, ip_count=ip_count, shared_asn=shared_asn, ip_block=i)

    # The deliberately-future-relationship domain, one extra sample near the
    # end of the timeline.
    future_check_time = _month(2023, 11)
    raw_samples.append(
        RawSample(
            source="synthetic",
            source_id="synthetic-future-check",
            raw_url=f"https://{FUTURE_RELATIONSHIP_DOMAIN}",
            raw_label="phishing",
            observed_at=future_check_time,
            collected_at=future_check_time,
        )
    )
    graphs[FUTURE_RELATIONSHIP_DOMAIN] = _graph_for(
        FUTURE_RELATIONSHIP_DOMAIN, future_check_time, ip_count=2, shared_asn=None, ip_block=200
    )

    return raw_samples, SyntheticGraphProvider(graphs=graphs)
