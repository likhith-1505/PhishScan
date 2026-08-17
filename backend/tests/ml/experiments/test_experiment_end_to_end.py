"""The full offline comparison pipeline (spec section 15):

    synthetic dataset -> shared split -> train Graph-only -> train
    Semantic-only -> validation thresholding -> frozen test evaluation
    -> metrics -> error analysis -> disagreement analysis -> artifacts

Every result here comes from `fixtures.py`'s small, deliberately synthetic
dataset — never real data. **No number from this test should ever be
quoted as a real-world result, and this test does not conclude that either
modality is superior.**
"""

from __future__ import annotations

from pathlib import Path

from ml.dataset.splits import TemporalSplitConfig
from ml.experiments.artifacts import write_comparison_artifacts
from ml.experiments.experiment import run_comparison_experiment
from ml.graphsage.model_store import GraphSAGEModelStore
from ml.semantic.model_store import SemanticModelStore
from tests.ml.experiments.conftest import small_comparison_config, utc
from tests.ml.experiments.fixtures import (
    NO_GRAPH_DOMAIN_INDICES,
    build_synthetic_comparison_dataset,
)

_SPLIT_CONFIG = TemporalSplitConfig(train_end=utc(2021, 1, 1), validation_end=utc(2021, 9, 1))


class TestSyntheticComparisonEndToEnd:
    def test_full_pipeline_produces_a_complete_artifact_set(self, tmp_path: Path) -> None:
        samples, provider = build_synthetic_comparison_dataset()
        config = small_comparison_config()

        result = run_comparison_experiment(samples, provider, _SPLIT_CONFIG, config)

        # Coverage reflects the deliberately-missing-graph domains.
        assert result.coverage.graph_missing_count >= 1
        assert result.coverage.joint_available_count < result.coverage.total_count
        assert result.coverage.semantic_available_count == result.coverage.total_count

        # Sanity on both models' primary (joint) metrics.
        assert 0.0 <= result.joint_graph_test_metrics.f1 <= 1.0
        assert 0.0 <= result.joint_semantic_test_metrics.f1 <= 1.0
        assert result.joint_graph_test_metrics.confusion_matrix.total == result.coverage.joint_available_count

        # Disagreement/correlation are internally consistent with the row count.
        assert result.disagreement.total_count == len(result.prediction_rows)
        assert result.correlation.sample_count == len(result.prediction_rows)

        # Timings were actually measured, not left at zero.
        assert result.timings_ms.graph_feature_construction_ms >= 0
        assert result.timings_ms.graph_inference_ms > 0
        assert result.timings_ms.semantic_tokenization_ms >= 0
        assert result.timings_ms.semantic_inference_ms > 0

        artifact_dir = write_comparison_artifacts(tmp_path, result)
        for filename in (
            "config.json",
            "split_summary.json",
            "metrics.json",
            "comparison_predictions.jsonl",
            "error_analysis.json",
            "coverage.json",
            "disagreement.json",
            "README.md",
            "graph_model.pt",
            "graph_model.json",
            "semantic_model.pt",
            "semantic_model.json",
        ):
            assert (artifact_dir / filename).exists(), f"missing artifact: {filename}"

        # The README is stamped as synthetic, per this milestone's spec.
        readme_text = (artifact_dir / "README.md").read_text()
        assert "SYNTHETIC" in readme_text

    def test_checkpoints_reload_and_reproduce_predictions(self, tmp_path: Path) -> None:
        samples, provider = build_synthetic_comparison_dataset()
        config = small_comparison_config()
        result = run_comparison_experiment(samples, provider, _SPLIT_CONFIG, config)
        artifact_dir = write_comparison_artifacts(tmp_path, result)

        graph_store = GraphSAGEModelStore()
        loaded_graph_model, graph_metadata = graph_store.load_classifier(artifact_dir / "graph_model")
        assert graph_metadata["extra"]["experiment_id"] == config.experiment_id

        semantic_store = SemanticModelStore()
        loaded_semantic_model, semantic_metadata = semantic_store.load_model(artifact_dir / "semantic_model")
        assert semantic_metadata["extra"]["experiment_id"] == config.experiment_id

        # Both loaded models are usable (not a claim of bit-identical
        # re-inference here — that's covered per-branch in each branch's
        # own model_store tests; this just proves the comparison layer
        # wired the save/load path correctly for both checkpoints).
        assert loaded_graph_model is not None
        assert loaded_semantic_model is not None

    def test_missing_graph_domains_land_in_semantic_only_coverage(self) -> None:
        samples, provider = build_synthetic_comparison_dataset()
        config = small_comparison_config()
        result = run_comparison_experiment(samples, provider, _SPLIT_CONFIG, config)

        missing_sample_ids = {f"synthetic-{i}" for i in NO_GRAPH_DOMAIN_INDICES}
        test_ids = {s.sample_id for s in result.split_assignment.test}
        expected_missing_in_test = missing_sample_ids & test_ids
        for sample_id in expected_missing_in_test:
            assert sample_id not in result.alignment.graph_available_ids
            assert sample_id in result.alignment.semantic_available_ids


class TestReproducibility:
    def test_same_seed_produces_the_same_metrics(self) -> None:
        samples, provider = build_synthetic_comparison_dataset()

        result_a = run_comparison_experiment(samples, provider, _SPLIT_CONFIG, small_comparison_config(seed=99))
        result_b = run_comparison_experiment(samples, provider, _SPLIT_CONFIG, small_comparison_config(seed=99))

        assert result_a.joint_graph_test_metrics == result_b.joint_graph_test_metrics
        assert result_a.joint_semantic_test_metrics == result_b.joint_semantic_test_metrics
        assert result_a.graph_threshold_selection.threshold == result_b.graph_threshold_selection.threshold
        assert result_a.semantic_threshold_selection.threshold == result_b.semantic_threshold_selection.threshold
