"""CPU timing measurements for the dataset-preparation stages — the
dataset-side counterpart to `tests/ml/test_performance.py` (which times the
encode/build/inference stages already). Measurements, not thresholds: see
that module's docstring for why nothing here is asserted as a pass/fail
latency budget. Numbers observed during development are recorded in
`backend/README.md`'s "Temporal GraphSAGE training" section.
"""

from __future__ import annotations

import time

from ml.dataset.dedup import deduplicate
from ml.dataset.normalize import normalize_samples
from ml.dataset.splits import chronological_split, derive_boundaries_from_distribution
from ml.dataset.temporal import TemporalSampleBuilder
from tests.ml.dataset.fixtures import build_synthetic_dataset


class TestDatasetPreparationTimings:
    def test_full_dataset_preparation_timing(self) -> None:
        raw_samples, graph_provider = build_synthetic_dataset()

        started = time.perf_counter()
        normalized, _errors = normalize_samples(raw_samples)
        normalize_ms = (time.perf_counter() - started) * 1000

        started = time.perf_counter()
        dedup_result = deduplicate(normalized)
        dedup_ms = (time.perf_counter() - started) * 1000

        started = time.perf_counter()
        graph_samples, _stats = TemporalSampleBuilder(graph_provider).build(dedup_result.kept)
        graph_snapshot_ms = (time.perf_counter() - started) * 1000

        started = time.perf_counter()
        split_config = derive_boundaries_from_distribution(graph_samples, train_fraction=0.6, validation_fraction=0.2)
        chronological_split(graph_samples, split_config)
        split_ms = (time.perf_counter() - started) * 1000

        print(
            f"\n[synthetic dataset, {len(raw_samples)} raw samples] "
            f"normalize={normalize_ms:.3f}ms dedup={dedup_ms:.3f}ms "
            f"graph_snapshot_build={graph_snapshot_ms:.3f}ms split={split_ms:.3f}ms"
        )
        assert len(graph_samples) == len(raw_samples)
