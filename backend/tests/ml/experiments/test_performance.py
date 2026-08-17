"""CPU timing measurements for the comparison pipeline — graph feature
construction/inference, semantic tokenization/inference, and the
comparison layer's own aggregation overhead, measured separately (spec
section 21). Never includes external DNS/RDAP/CT latency — this pipeline
runs entirely against a `SyntheticGraphProvider` here, no network involved
at all. Measurements, not thresholds — consistent with every other
`test_performance.py` in this project.
"""

from __future__ import annotations

from ml.dataset.splits import TemporalSplitConfig
from ml.experiments.experiment import run_comparison_experiment
from tests.ml.experiments.conftest import small_comparison_config, utc
from tests.ml.experiments.fixtures import build_synthetic_comparison_dataset

_SPLIT_CONFIG = TemporalSplitConfig(train_end=utc(2021, 1, 1), validation_end=utc(2021, 9, 1))


class TestComparisonCPUTimings:
    def test_reports_separate_timings_for_each_stage(self) -> None:
        samples, provider = build_synthetic_comparison_dataset()
        config = small_comparison_config()

        result = run_comparison_experiment(samples, provider, _SPLIT_CONFIG, config)
        timings = result.timings_ms

        print(
            f"\n[comparison, {len(samples)} samples] "
            f"graph_feature_construction={timings.graph_feature_construction_ms:.3f}ms "
            f"graph_inference={timings.graph_inference_ms:.3f}ms "
            f"semantic_tokenization={timings.semantic_tokenization_ms:.3f}ms "
            f"semantic_inference={timings.semantic_inference_ms:.3f}ms "
            f"aggregation={timings.aggregation_ms:.3f}ms"
        )

        assert timings.graph_inference_ms > 0
        assert timings.semantic_inference_ms > 0
        assert timings.aggregation_ms >= 0
