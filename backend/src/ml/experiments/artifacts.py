"""Writes one `ComparisonExperimentResult` to a structured, reproducible
artifact directory — the same `artifacts/experiments/<experiment-id>/`
convention both branches already use individually:

    artifacts/experiments/<experiment-id>/
        config.json                  ComparisonExperimentConfig — every seed, every hyperparameter
        split_summary.json           shared TRAIN/VALIDATION/TEST boundaries, counts, time ranges, coverage
        metrics.json                 both models' metrics: full, joint, cold-start-grouped, truncation-grouped, calibration
        comparison_predictions.jsonl one row per joint-subset test sample — the future fusion experiment's input
        error_analysis.json          per-category sample IDs (false positives/negatives, disagreements)
        coverage.json                graph/semantic/joint coverage counts
        disagreement.json            disagreement/complementarity counts + output correlation
        README.md                    a short, generated summary — stamped SYNTHETIC when the config says so
        graph_model.pt / .json       the trained GraphOnlyModel checkpoint (GraphSAGEModelStore)
        semantic_model.pt / .json    the trained SemanticOnlyModel checkpoint (SemanticModelStore)

Never committed — see `backend/.gitignore`.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import date, datetime
from pathlib import Path
from typing import Any

from ml.experiments.disagreement import categorize_samples
from ml.experiments.experiment import ComparisonExperimentResult
from ml.graphsage.model_store import GraphSAGEModelStore
from ml.semantic.model_store import SemanticModelStore


def _json_default(value: object) -> object:
    if isinstance(value, datetime | date):
        return value.isoformat()
    raise TypeError(f"object of type {type(value)!r} is not JSON serializable")


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, default=_json_default))


def _metrics_group_json(group: dict[Any, Any]) -> dict[str, Any]:
    return {(key.value if hasattr(key, "value") else str(key)): (asdict(value) if value is not None else None) for key, value in group.items()}


def _render_readme(result: ComparisonExperimentResult) -> str:
    is_synthetic = "synthetic" in result.config.dataset_description.lower()
    lines: list[str] = []
    if is_synthetic:
        lines.append("# SYNTHETIC / PIPELINE VALIDATION ONLY")
        lines.append("")
        lines.append(
            "Every number in this experiment comes from a synthetic fixture, not real phishing/legitimate "
            "data. Nothing here is a real-world result, and neither modality should be read as superior "
            "based on it."
        )
        lines.append("")
    lines.append(f"# Comparison experiment: {result.config.experiment_id}")
    lines.append("")
    lines.append(f"Dataset: {result.config.dataset_description}")
    lines.append("")
    lines.append("## Coverage (test split)")
    lines.append(
        f"- total={result.coverage.total_count} graph_available={result.coverage.graph_available_count} "
        f"semantic_available={result.coverage.semantic_available_count} joint={result.coverage.joint_available_count}"
    )
    lines.append("")
    lines.append("## Primary comparison (joint subset)")
    lines.append(
        f"- Graph-only  F1={result.joint_graph_test_metrics.f1} precision={result.joint_graph_test_metrics.precision} "
        f"recall={result.joint_graph_test_metrics.recall}"
    )
    lines.append(
        f"- Semantic-only F1={result.joint_semantic_test_metrics.f1} precision={result.joint_semantic_test_metrics.precision} "
        f"recall={result.joint_semantic_test_metrics.recall}"
    )
    lines.append(f"- F1 difference (graph - semantic): {round(result.joint_graph_test_metrics.f1 - result.joint_semantic_test_metrics.f1, 6)}")
    lines.append("")
    lines.append("## Disagreement")
    lines.append(
        f"- agreement_rate={result.correlation.agreement_rate} disagreement_rate={result.disagreement.disagreement_rate} "
        f"both_correct={result.disagreement.both_correct} both_wrong={result.disagreement.both_wrong} "
        f"graph_correct_semantic_wrong={result.disagreement.graph_correct_semantic_wrong} "
        f"semantic_correct_graph_wrong={result.disagreement.semantic_correct_graph_wrong}"
    )
    lines.append("")
    lines.append("See config.json, metrics.json, coverage.json, disagreement.json, and error_analysis.json for full detail.")
    return "\n".join(lines) + "\n"


def write_comparison_artifacts(
    base_dir: Path,
    result: ComparisonExperimentResult,
    *,
    graph_model_store: GraphSAGEModelStore | None = None,
    semantic_model_store: SemanticModelStore | None = None,
) -> Path:
    experiment_dir = Path(base_dir) / "experiments" / result.config.experiment_id
    experiment_dir.mkdir(parents=True, exist_ok=True)

    _write_json(experiment_dir / "config.json", result.config.to_json_dict())

    _write_json(
        experiment_dir / "split_summary.json",
        {
            "split": asdict(result.split_assignment.summary),
            "coverage": asdict(result.coverage),
            "graph_build_stats": asdict(result.alignment.build_stats),
        },
    )

    _write_json(
        experiment_dir / "metrics.json",
        {
            "graph_full_coverage": asdict(result.graph_test_metrics),
            "semantic_full_coverage": asdict(result.semantic_test_metrics),
            "joint_graph": asdict(result.joint_graph_test_metrics),
            "joint_semantic": asdict(result.joint_semantic_test_metrics),
            "graph_by_cold_start_group": _metrics_group_json(result.graph_metrics_by_cold_start_group),
            "semantic_by_cold_start_group": _metrics_group_json(result.semantic_metrics_by_cold_start_group),
            "semantic_by_truncation": _metrics_group_json(result.semantic_metrics_by_truncation),
            "semantic_truncation_rate": result.semantic_truncation_rate,
            "graph_threshold_selection": asdict(result.graph_threshold_selection),
            "semantic_threshold_selection": asdict(result.semantic_threshold_selection),
            "graph_calibration": asdict(result.graph_calibration),
            "semantic_calibration": asdict(result.semantic_calibration),
            "f1_difference_graph_minus_semantic": round(
                result.joint_graph_test_metrics.f1 - result.joint_semantic_test_metrics.f1, 6
            ),
        },
    )

    predictions_payload = []
    for row in result.prediction_rows:
        payload = asdict(row)
        payload["label"] = row.label.value
        payload["graph_context_group"] = row.graph_context_group.value
        predictions_payload.append(payload)
    with (experiment_dir / "comparison_predictions.jsonl").open("w") as handle:
        for payload in predictions_payload:
            handle.write(json.dumps(payload) + "\n")

    error_ids = categorize_samples(result.prediction_rows)
    _write_json(
        experiment_dir / "error_analysis.json",
        {
            "disagreement_counts": asdict(result.disagreement),
            "sample_ids": asdict(error_ids),
        },
    )

    _write_json(experiment_dir / "coverage.json", asdict(result.coverage))

    _write_json(
        experiment_dir / "disagreement.json",
        {
            "disagreement": asdict(result.disagreement),
            "correlation": asdict(result.correlation),
        },
    )

    (experiment_dir / "README.md").write_text(_render_readme(result))

    graph_store = graph_model_store or GraphSAGEModelStore()
    graph_store.save_classifier(
        result.graph_model,
        experiment_dir / "graph_model",
        extra_metadata={
            "experiment_id": result.config.experiment_id,
            "dataset_description": result.config.dataset_description,
            "selected_threshold": result.graph_threshold_selection.threshold,
        },
    )

    semantic_store = semantic_model_store or SemanticModelStore()
    semantic_store.save_model(
        result.semantic_model,
        experiment_dir / "semantic_model",
        extra_metadata={
            "experiment_id": result.config.experiment_id,
            "dataset_description": result.config.dataset_description,
            "selected_threshold": result.semantic_threshold_selection.threshold,
        },
    )

    return experiment_dir
