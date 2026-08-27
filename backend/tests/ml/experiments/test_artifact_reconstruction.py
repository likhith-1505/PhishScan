"""A skeptical reviewer reconstructs one comparison experiment from its
saved artifacts alone and arrives at the same numbers — the success
criterion this audit exists to protect (spec sections 20, 21, 36), plus
the run-isolation guarantees (sections 15-17, 22, 29): RUN B can never
consume RUN A's artifacts, and a reused experiment id is refused rather
than silently overwritten.

Every recomputation here is done by hand from the JSON/JSONL files — the
confusion matrix is counted from prediction rows, precision/recall are the
textbook ratios — not by calling back into `run_comparison_experiment`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ml.dataset.splits import TemporalSplitConfig
from ml.experiments.artifacts import write_comparison_artifacts
from ml.experiments.errors import ComparisonError, ComparisonErrorCode
from ml.experiments.experiment import ComparisonExperimentResult, run_comparison_experiment
from tests.ml.experiments.conftest import small_comparison_config, utc
from tests.ml.experiments.fixtures import build_synthetic_comparison_dataset

_SPLIT_CONFIG = TemporalSplitConfig(train_end=utc(2021, 1, 1), validation_end=utc(2021, 9, 1))

_Row = dict[str, Any]


def _read_jsonl(path: Path) -> list[_Row]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _confusion(rows: list[_Row], *, probability_key: str, threshold: float) -> tuple[int, int, int, int]:
    tp = fp = tn = fn = 0
    for row in rows:
        predicted_positive = row[probability_key] >= threshold
        actual_positive = row["label"] == "phishing"
        if predicted_positive and actual_positive:
            tp += 1
        elif predicted_positive:
            fp += 1
        elif actual_positive:
            fn += 1
        else:
            tn += 1
    return tp, fp, tn, fn


def _precision_recall_f1(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return round(precision, 6), round(recall, 6), round(f1, 6)


def _write_experiment(tmp_path: Path, *, seed: int = 4242) -> tuple[ComparisonExperimentResult, Path]:
    samples, provider = build_synthetic_comparison_dataset()
    config = small_comparison_config(seed=seed)
    result = run_comparison_experiment(samples, provider, _SPLIT_CONFIG, config)
    artifact_dir = write_comparison_artifacts(tmp_path, result)
    return result, artifact_dir


class TestReconstructMetricsFromArtifacts:
    def test_joint_metrics_recompute_from_comparison_predictions(self, tmp_path: Path) -> None:
        _, artifact_dir = _write_experiment(tmp_path)
        metrics = json.loads((artifact_dir / "metrics.json").read_text())
        rows = _read_jsonl(artifact_dir / "comparison_predictions.jsonl")

        graph_threshold = metrics["graph_threshold_selection"]["threshold"]
        semantic_threshold = metrics["semantic_threshold_selection"]["threshold"]

        for probability_key, threshold, reported in (
            ("graph_probability", graph_threshold, metrics["joint_graph"]),
            ("semantic_probability", semantic_threshold, metrics["joint_semantic"]),
        ):
            tp, fp, tn, fn = _confusion(rows, probability_key=probability_key, threshold=threshold)
            assert {
                "true_positive": tp,
                "false_positive": fp,
                "true_negative": tn,
                "false_negative": fn,
            } == reported["confusion_matrix"]
            precision, recall, f1 = _precision_recall_f1(tp, fp, fn)
            assert (precision, recall, f1) == (reported["precision"], reported["recall"], reported["f1"])

    def test_full_coverage_metrics_recompute_from_per_modality_predictions(self, tmp_path: Path) -> None:
        _, artifact_dir = _write_experiment(tmp_path)
        metrics = json.loads((artifact_dir / "metrics.json").read_text())

        for filename, reported in (
            ("graph_test_predictions.jsonl", metrics["graph_full_coverage"]),
            ("semantic_test_predictions.jsonl", metrics["semantic_full_coverage"]),
        ):
            rows = _read_jsonl(artifact_dir / filename)
            assert rows
            threshold = rows[0]["threshold"]
            assert all(row["threshold"] == threshold for row in rows)
            assert all(row["prediction"] == (row["probability"] >= threshold) for row in rows)

            tp, fp, tn, fn = _confusion(rows, probability_key="probability", threshold=threshold)
            assert {
                "true_positive": tp,
                "false_positive": fp,
                "true_negative": tn,
                "false_negative": fn,
            } == reported["confusion_matrix"]
            precision, recall, f1 = _precision_recall_f1(tp, fp, fn)
            assert (precision, recall, f1) == (reported["precision"], reported["recall"], reported["f1"])

    def test_coverage_counts_recompute_from_the_manifest(self, tmp_path: Path) -> None:
        _, artifact_dir = _write_experiment(tmp_path)
        coverage = json.loads((artifact_dir / "coverage.json").read_text())
        manifest = _read_jsonl(artifact_dir / "manifest.jsonl")

        graph_available = sum(1 for row in manifest if row["graph_available"])
        semantic_available = sum(1 for row in manifest if row["semantic_available"])
        joint = sum(1 for row in manifest if row["graph_available"] and row["semantic_available"])
        neither = sum(1 for row in manifest if not row["graph_available"] and not row["semantic_available"])

        assert len(manifest) == coverage["total_count"]
        assert graph_available == coverage["graph_available_count"]
        assert semantic_available == coverage["semantic_available_count"]
        assert joint == coverage["joint_available_count"]
        assert neither == coverage["neither_available_count"]
        assert (
            coverage["joint_available_count"]
            + coverage["graph_only_count"]
            + coverage["semantic_only_count"]
            + coverage["neither_available_count"]
            == coverage["total_count"]
        )

    def test_manifest_rows_are_joinable_to_prediction_rows(self, tmp_path: Path) -> None:
        _, artifact_dir = _write_experiment(tmp_path)
        manifest = {row["sample_id"]: row for row in _read_jsonl(artifact_dir / "manifest.jsonl")}
        predictions = _read_jsonl(artifact_dir / "comparison_predictions.jsonl")

        assert predictions
        for row in predictions:
            entry = manifest[row["sample_id"]]  # KeyError here would be the bug
            assert entry["label"] == row["label"]
            assert entry["target_domain"] == row["target_domain"]
            assert entry["graph_available"] and entry["semantic_available"]

    def test_run_metadata_identifies_the_run(self, tmp_path: Path) -> None:
        result, artifact_dir = _write_experiment(tmp_path)
        metadata = json.loads((artifact_dir / "run_metadata.json").read_text())
        assert metadata["experiment_id"] == result.config.experiment_id
        assert metadata["random_seed"] == result.config.random_seed
        assert len(metadata["dataset_fingerprint"]) == 64  # sha256 hex
        assert metadata["sample_counts"]["test"] == len(result.split_assignment.test)
        assert "torch" in metadata["library_versions"]
        assert "code" in metadata


class TestRunIsolation:
    def test_reusing_an_experiment_id_is_refused_not_silently_overwritten(self, tmp_path: Path) -> None:
        _, artifact_dir = _write_experiment(tmp_path)
        samples, provider = build_synthetic_comparison_dataset()
        result_b = run_comparison_experiment(samples, provider, _SPLIT_CONFIG, small_comparison_config())

        with pytest.raises(ComparisonError) as exc:
            write_comparison_artifacts(tmp_path, result_b)
        assert exc.value.code is ComparisonErrorCode.ARTIFACT_COLLISION
        assert str(artifact_dir) in str(exc.value)

    def test_overwrite_true_replaces_the_directory_and_leaves_nothing_stale(self, tmp_path: Path) -> None:
        # RUN A, plus a hand-planted stale file that a later run must not
        # leave lying around next to fresh results.
        _, artifact_dir = _write_experiment(tmp_path, seed=1)
        (artifact_dir / "stale_from_run_a.txt").write_text("run A only")
        (artifact_dir / "graph_test_predictions.jsonl").write_text('{"corrupt": true}\n')

        # RUN B: a smaller dataset and a different seed — genuinely different.
        samples, provider = build_synthetic_comparison_dataset()
        result_b = run_comparison_experiment(samples[:-6], provider, _SPLIT_CONFIG, small_comparison_config(seed=7))
        write_comparison_artifacts(tmp_path, result_b, overwrite=True)

        assert not (artifact_dir / "stale_from_run_a.txt").exists()  # the whole dir was cleared

        # metrics.json now reflects RUN B, and RUN B's freshly written
        # prediction file reconstructs to RUN B's own numbers.
        metrics = json.loads((artifact_dir / "metrics.json").read_text())
        rows = _read_jsonl(artifact_dir / "graph_test_predictions.jsonl")
        threshold = rows[0]["threshold"]
        tp, fp, tn, fn = _confusion(rows, probability_key="probability", threshold=threshold)
        assert {
            "true_positive": tp,
            "false_positive": fp,
            "true_negative": tn,
            "false_negative": fn,
        } == metrics["graph_full_coverage"]["confusion_matrix"]
        assert {row["sample_id"] for row in rows} == {
            row.sample_id for row in result_b.graph_test_predictions
        }

    def test_a_different_dataset_yields_a_different_fingerprint(self, tmp_path: Path) -> None:
        result_a, dir_a = _write_experiment(tmp_path / "a", seed=4242)

        # A different dataset: drop the last few samples.
        samples, provider = build_synthetic_comparison_dataset()
        smaller = samples[:-4]
        result_b = run_comparison_experiment(smaller, provider, _SPLIT_CONFIG, small_comparison_config(seed=4242))
        dir_b = write_comparison_artifacts(tmp_path / "b", result_b)

        fp_a = json.loads((dir_a / "run_metadata.json").read_text())["dataset_fingerprint"]
        fp_b = json.loads((dir_b / "run_metadata.json").read_text())["dataset_fingerprint"]
        assert fp_a != fp_b

    def test_the_same_dataset_and_seed_yields_the_same_fingerprint(self, tmp_path: Path) -> None:
        _, dir_a = _write_experiment(tmp_path / "a")
        _, dir_b = _write_experiment(tmp_path / "b")
        fp_a = json.loads((dir_a / "run_metadata.json").read_text())["dataset_fingerprint"]
        fp_b = json.loads((dir_b / "run_metadata.json").read_text())["dataset_fingerprint"]
        assert fp_a == fp_b
