"""Writes one `ComparisonExperimentResult` to a structured, reproducible
artifact directory — the same `artifacts/experiments/<experiment-id>/`
convention both branches already use individually:

    artifacts/experiments/<experiment-id>/
        config.json                  ComparisonExperimentConfig — every seed, every hyperparameter
        run_metadata.json            code commit, library versions, dataset fingerprint, write time
        split_summary.json           shared TRAIN/VALIDATION/TEST boundaries, counts, time ranges, coverage
        manifest.jsonl               one row per test sample — identity, availability, group, truncation (all samples)
        metrics.json                 both models' metrics: full, joint, cold-start-grouped, truncation-grouped, calibration
        comparison_predictions.jsonl one row per joint-subset test sample — the future fusion experiment's input
        graph_test_predictions.jsonl one row per test sample the graph branch scored — backs `graph_full_coverage`
        semantic_test_predictions.jsonl one row per test sample the semantic branch scored — backs `semantic_full_coverage`
        error_analysis.json          per-category sample IDs (false positives/negatives, disagreements)
        coverage.json                graph/semantic/joint coverage counts
        disagreement.json            disagreement/complementarity counts + output correlation
        README.md                    a short, generated summary — stamped SYNTHETIC when the config says so
        graph_model.pt / .json       the trained GraphOnlyModel checkpoint (GraphSAGEModelStore)
        semantic_model.pt / .json    the trained SemanticOnlyModel checkpoint (SemanticModelStore)

Every reported metric is independently reconstructible from a saved
artifact: the joint metrics from `comparison_predictions.jsonl`, the
full-coverage metrics from the two `*_test_predictions.jsonl` files, and
the coverage counts from `manifest.jsonl`. See
`tests/ml/experiments/test_artifact_reconstruction.py`.

RUN ISOLATION
===============
The directory is named by `experiment_id` alone. `write_comparison_artifacts`
refuses to write into an existing non-empty directory unless
`overwrite=True` — a second run that reuses an id does not silently
interleave its artifacts with the first run's (a stale `metrics.json` next
to fresh predictions, a checkpoint from a different config). Nothing here
*reads* a prior run's artifacts; each run trains from scratch.

Never committed — see `backend/.gitignore`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, date, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from ml.experiments.disagreement import categorize_samples
from ml.experiments.errors import ComparisonError, ComparisonErrorCode
from ml.experiments.experiment import ComparisonExperimentResult
from ml.graphsage.model_store import GraphSAGEModelStore
from ml.semantic.model_store import SemanticModelStore


def _json_default(value: object) -> object:
    if isinstance(value, datetime | date):
        return value.isoformat()
    raise TypeError(f"object of type {type(value)!r} is not JSON serializable")


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, default=_json_default))


def _git_commit() -> dict[str, Any]:
    """Best-effort `(commit, dirty)` of the checkout this ran in — `None`
    when git isn't available or this isn't a working tree. Recorded so a
    result can be tied back to the code that produced it (spec section 19);
    deliberately not a full experiment-tracking system."""
    repo_root = Path(__file__).resolve().parents[4]
    try:
        commit = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        ).stdout
        return {"commit": commit or None, "dirty": bool(status.strip())}
    except (OSError, subprocess.SubprocessError):
        return {"commit": None, "dirty": None}


def _library_versions() -> dict[str, str | None]:
    versions: dict[str, str | None] = {}
    for name in ("torch", "torch_geometric"):
        try:
            versions[name] = __import__(name).__version__
        except (ImportError, AttributeError):
            versions[name] = None
    return versions


def _dataset_fingerprint(result: ComparisonExperimentResult) -> str:
    """A stable digest of the *labelled sample set* this run consumed —
    every sample's id, canonical target, label, reference time and time
    confidence, order-independent. Two runs with the same fingerprint saw
    the same dataset; a different fingerprint in `run_metadata.json` is the
    signal that a "same experiment" claim is actually comparing different
    data (spec sections 16/22/23)."""
    digest = sha256()
    for sample_id in sorted(result.alignment.normalized_samples_by_id):
        s = result.alignment.normalized_samples_by_id[sample_id]
        digest.update(
            f"{s.sample_id}|{s.target_domain}|{s.label.value}|"
            f"{s.reference_time.isoformat()}|{s.reference_time_confidence.value}\n".encode()
        )
    return digest.hexdigest()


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
    overwrite: bool = False,
) -> Path:
    experiment_dir = Path(base_dir) / "experiments" / result.config.experiment_id
    if experiment_dir.exists() and any(experiment_dir.iterdir()):
        if not overwrite:
            raise ComparisonError(
                ComparisonErrorCode.ARTIFACT_COLLISION,
                f"experiment artifact directory {experiment_dir} already exists and is not empty — a previous run with "
                f"experiment_id={result.config.experiment_id!r} wrote there. Refusing to interleave this run's artifacts "
                "with it. Pass overwrite=True to replace it, or choose a new experiment_id.",
            )
        # overwrite means *replace*, not merge: clear the whole directory so
        # no file from the previous run can survive as a stale sibling.
        shutil.rmtree(experiment_dir)
    experiment_dir.mkdir(parents=True, exist_ok=True)

    _write_json(experiment_dir / "config.json", result.config.to_json_dict())

    _write_json(
        experiment_dir / "run_metadata.json",
        {
            "experiment_id": result.config.experiment_id,
            "written_at": datetime.now(UTC).isoformat(),
            "code": _git_commit(),
            "python_version": sys.version.split()[0],
            "library_versions": _library_versions(),
            "dataset_fingerprint": _dataset_fingerprint(result),
            "random_seed": result.config.random_seed,
            "sample_counts": {
                "total": len(result.alignment.normalized_samples_by_id),
                "train": len(result.split_assignment.train),
                "validation": len(result.split_assignment.validation),
                "test": len(result.split_assignment.test),
            },
        },
    )

    _write_json(
        experiment_dir / "split_summary.json",
        {
            "split": asdict(result.split_assignment.summary),
            "coverage": asdict(result.coverage),
            "graph_build_stats": asdict(result.alignment.build_stats),
        },
    )

    with (experiment_dir / "manifest.jsonl").open("w") as handle:
        for entry in result.manifest:
            payload = asdict(entry)
            payload["label"] = entry.label.value
            payload["reference_time"] = entry.reference_time.isoformat()
            payload["graph_context_group"] = (
                entry.graph_context_group.value if entry.graph_context_group is not None else None
            )
            handle.write(json.dumps(payload) + "\n")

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

    for filename, modality_rows in (
        ("graph_test_predictions.jsonl", result.graph_test_predictions),
        ("semantic_test_predictions.jsonl", result.semantic_test_predictions),
    ):
        with (experiment_dir / filename).open("w") as handle:
            for modality_row in modality_rows:
                payload = asdict(modality_row)
                payload["label"] = modality_row.label.value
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
