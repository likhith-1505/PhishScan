"""A small, deliberately synthetic dataset for the comparison pipeline's
end-to-end regression test — never real data (see `ml/dataset/__init__.py`'s
"REAL DATASET STATUS" note, which applies identically here). Deliberately
includes a few domains with **no** graph coverage, so the coverage/alignment
statistics this milestone exists to report have something real to show —
an all-100%-covered fixture would never exercise that code path.
"""

from __future__ import annotations

from datetime import UTC, datetime

from domain.infrastructure.models import InfrastructureGraph
from ml.dataset.graph_provider import SyntheticGraphProvider
from ml.dataset.labels import Label
from ml.dataset.types import NormalizedSample
from tests.ml.experiments.conftest import graph_with_n_ips, make_normalized_sample

NO_GRAPH_DOMAIN_INDICES = frozenset({3, 15, 25})
"""These samples' domains are deliberately absent from the
`SyntheticGraphProvider` — the graph branch cannot evaluate them, the
semantic branch can. Exercises `graph_missing_count`/`semantic_only_count`
with real, nonzero values. Chosen to land in each of the three default
test split's partitions (train/validation/test — see
`tests/ml/experiments/test_experiment_end_to_end.py`'s `_SPLIT_CONFIG`),
so missing-graph coverage is exercised throughout, not just in one
partition."""


def _month(year: int, month: int) -> datetime:
    return datetime(year, month, 1, tzinfo=UTC)


def build_synthetic_comparison_dataset() -> tuple[list[NormalizedSample], SyntheticGraphProvider]:
    samples: list[NormalizedSample] = []
    graphs: dict[str, InfrastructureGraph] = {}
    month_cursor = _month(2020, 1)

    for i in range(30):
        is_phishing = i % 2 == 0
        label = Label.PHISHING if is_phishing else Label.LEGITIMATE
        domain = f"{'phish' if is_phishing else 'legit'}-{i:02d}.example"
        url = f"https://{domain}/{'login/verify' if is_phishing else 'products/item'}"
        reference_time = month_cursor

        next_month = month_cursor.month + 1
        next_year = month_cursor.year + (next_month - 1) // 12
        month_cursor = _month(next_year, ((next_month - 1) % 12) + 1)

        samples.append(make_normalized_sample(sample_id=f"synthetic-{i}", url=url, label=label, reference_time=reference_time))

        if i not in NO_GRAPH_DOMAIN_INDICES:
            ip_count = 0 if i % 7 == 0 else (i % 5) + 1
            graphs[domain] = graph_with_n_ips(domain, ip_count, first_seen=reference_time)

    return samples, SyntheticGraphProvider(graphs=graphs)
