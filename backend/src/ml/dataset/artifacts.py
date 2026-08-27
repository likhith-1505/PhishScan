"""Writes one `ExperimentResult` to a structured, reproducible artifact
directory:

    artifacts/experiments/<experiment-id>/
        config.json             ExperimentConfig — everything needed to reconstruct this run
        metrics.json            test metrics, overall and by cold-start group
        confusion_matrix.json   the test-set confusion matrix at the frozen threshold
        split_summary.json      split boundaries, per-split counts, overlap diagnostics
        feature_schema.json     the exact node feature schema this run's checkpoint expects
        model_metadata.json     training history, chosen threshold, timings
        model.pt / model.json   the trained GraphOnlyModel checkpoint (GraphSAGEModelStore)

Never committed to the repository — see `backend/.gitignore`. Nothing here
downloads, fabricates, or embeds a real dataset; every value written is
either configuration the caller supplied or a measurement taken during
`run_experiment`.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import asdict
from datetime import date, datetime
from pathlib import Path
from typing import Any

from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.experiment import ExperimentResult
from ml.graphsage.features import EDGE_TYPE_ORDER, NODE_DENSE_FEATURE_NAMES, NODE_TYPE_ORDER
from ml.graphsage.model_store import GraphSAGEModelStore


def _json_default(value: object) -> object:
    if isinstance(value, datetime | date):
        return value.isoformat()
    raise TypeError(f"object of type {type(value)!r} is not JSON serializable")


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, default=_json_default))


def write_experiment_artifacts(
    base_dir: Path, result: ExperimentResult, *, model_store: GraphSAGEModelStore | None = None, overwrite: bool = False
) -> Path:
    experiment_dir = Path(base_dir) / "experiments" / result.config.experiment_id
    if experiment_dir.exists() and any(experiment_dir.iterdir()):
        if not overwrite:
            raise DatasetError(
                DatasetErrorCode.ARTIFACT_COLLISION,
                f"experiment artifact directory {experiment_dir} already exists and is not empty — a previous run with "
                f"experiment_id={result.config.experiment_id!r} wrote there. Pass overwrite=True to replace it, or "
                "choose a new experiment_id.",
            )
        shutil.rmtree(experiment_dir)
    experiment_dir.mkdir(parents=True, exist_ok=True)

    _write_json(experiment_dir / "config.json", result.config.to_json_dict())

    _write_json(
        experiment_dir / "metrics.json",
        {
            "test": asdict(result.test_metrics),
            "test_by_cold_start_group": {
                group.value: (asdict(metrics) if metrics is not None else None)
                for group, metrics in result.test_metrics_by_cold_start_group.items()
            },
            "validation_at_selected_threshold": asdict(result.threshold_selection.validation_metrics),
        },
    )

    _write_json(experiment_dir / "confusion_matrix.json", asdict(result.test_metrics.confusion_matrix))

    _write_json(
        experiment_dir / "split_summary.json",
        {
            "split": asdict(result.split_assignment.summary),
            "overlap": asdict(result.overlap_report),
        },
    )

    _write_json(
        experiment_dir / "feature_schema.json",
        {
            "node_type_order": [t.value for t in NODE_TYPE_ORDER],
            "edge_type_order": [t.value for t in EDGE_TYPE_ORDER],
            "node_dense_feature_names": list(NODE_DENSE_FEATURE_NAMES),
            "hash_buckets": result.config.encoder_config.hash_buckets,
        },
    )

    _write_json(
        experiment_dir / "model_metadata.json",
        {
            "epoch_history": [asdict(e) for e in result.training_result.epoch_history],
            "best_epoch": result.training_result.best_epoch,
            "stopped_early": result.training_result.stopped_early,
            "legitimate_weight": result.training_result.legitimate_weight,
            "phishing_weight": result.training_result.phishing_weight,
            "threshold_selection": asdict(result.threshold_selection),
            "timings_ms": asdict(result.timings_ms),
        },
    )

    store = model_store or GraphSAGEModelStore()
    store.save_classifier(
        result.model,
        experiment_dir / "model",
        extra_metadata={
            "experiment_id": result.config.experiment_id,
            "dataset_description": result.config.dataset_description,
            "train_sample_count": len(result.split_assignment.train),
            "validation_sample_count": len(result.split_assignment.validation),
            "test_sample_count": len(result.split_assignment.test),
            "selected_threshold": result.threshold_selection.threshold,
        },
    )

    return experiment_dir
