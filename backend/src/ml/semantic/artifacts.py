"""Writes one `SemanticExperimentResult` to a structured, reproducible
artifact directory — the same `artifacts/experiments/<experiment-id>/`
convention `ml.dataset.artifacts.write_experiment_artifacts` uses for the
graph branch, so both modalities' outputs live side by side:

    artifacts/experiments/<experiment-id>/
        config.json             SemanticExperimentConfig
        metrics.json            test metrics, overall and by URL diagnostic group
        confusion_matrix.json   the test-set confusion matrix at the frozen threshold
        tokenizer_schema.json   vocabulary size/fingerprint, max sequence length
        model_metadata.json     epoch-by-epoch training history, truncation rate, timings
        model.pt / model.json   the trained SemanticOnlyModel checkpoint (SemanticModelStore)

Never committed — see `backend/.gitignore`.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import asdict
from datetime import date, datetime
from pathlib import Path
from typing import Any

from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.experiment import SemanticExperimentResult
from ml.semantic.model_store import SemanticModelStore
from ml.semantic.tokenizer import VOCAB_SIZE, vocab_fingerprint


def _json_default(value: object) -> object:
    if isinstance(value, datetime | date):
        return value.isoformat()
    raise TypeError(f"object of type {type(value)!r} is not JSON serializable")


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, default=_json_default))


def write_semantic_experiment_artifacts(
    base_dir: Path, result: SemanticExperimentResult, *, model_store: SemanticModelStore | None = None, overwrite: bool = False
) -> Path:
    experiment_dir = Path(base_dir) / "experiments" / result.config.experiment_id
    if experiment_dir.exists() and any(experiment_dir.iterdir()):
        if not overwrite:
            raise SemanticError(
                SemanticErrorCode.ARTIFACT_COLLISION,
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
            "test_by_url_diagnostic_group": {
                flag.value: (asdict(metrics) if metrics is not None else None)
                for flag, metrics in result.test_metrics_by_url_group.items()
            },
            "validation_at_selected_threshold": asdict(result.threshold_selection.validation_metrics),
        },
    )

    _write_json(experiment_dir / "confusion_matrix.json", asdict(result.test_metrics.confusion_matrix))

    _write_json(
        experiment_dir / "tokenizer_schema.json",
        {
            "vocab_size": VOCAB_SIZE,
            "vocab_fingerprint": vocab_fingerprint(),
            "max_sequence_length": result.config.encoder_config.max_sequence_length,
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
            "train_truncated_count": result.training_result.train_truncated_count,
            "train_truncated_fraction": result.training_result.train_truncated_fraction,
            "threshold_selection": asdict(result.threshold_selection),
            "timings_ms": asdict(result.timings_ms),
        },
    )

    store = model_store or SemanticModelStore()
    store.save_model(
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
