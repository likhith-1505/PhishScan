"""`SemanticModelStore` — safe, explicit, versioned persistence for
`SemanticOnlyModel`, mirroring `ml.graphsage.model_store.GraphSAGEModelStore`'s
format and safety rules exactly, as an independent implementation (this
package never imports `ml.graphsage` — see `ml/semantic/__init__.py`).

A checkpoint is two files, both written next to `path` with fixed
extensions:

  <path>.pt    the model's `state_dict()` only — a plain dict of tensors,
               nothing else. Loaded with `torch.load(..., weights_only=True)`,
               PyTorch's safe-loading mode. Never a pickled `nn.Module`.
  <path>.json  human-readable metadata: format version, the exact
               `SemanticEncoderConfig` and `classifier_hidden_dimension`
               needed to reconstruct the architecture, the tokenizer's
               vocabulary fingerprint (see below), a save timestamp, and
               caller-supplied `extra` metadata (training sample count,
               dataset description, selected threshold — never labels or
               raw URLs).

VOCABULARY FINGERPRINT
=========================
`CharTokenizer`'s vocabulary is a fixed constant in code
(`tokenizer.py::_CHARACTER_SET`), not fitted from data — there is no
vocabulary *file* to version. What can still silently break a checkpoint is
someone reordering or resizing that character set after weights were
trained against it (every character's embedding row is at the ID it had
when trained). `vocab_fingerprint` — a SHA-256 hash of the character set,
in order, joined — makes that reordering detectable: `load_model` refuses a
checkpoint whose fingerprint doesn't match this build's current vocabulary,
the same "don't guess" policy `CHECKPOINT_FORMAT_VERSION` already applies
to the file format itself.

No trained checkpoint is committed to this repository — see
`backend/.gitignore` and `backend/README.md`. Tests exercise the full
save/load round trip against a tiny, freshly-initialized model written to a
temporary directory, never a committed artifact.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import torch

from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.tokenizer import vocab_fingerprint

CHECKPOINT_FORMAT_VERSION = 1


class SemanticModelStore:
    def save_model(self, model: SemanticOnlyModel, path: Path, *, extra_metadata: dict[str, Any] | None = None) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        weights_path = path.with_suffix(".pt")
        metadata_path = path.with_suffix(".json")

        torch.save(model.state_dict(), weights_path)

        metadata = {
            "format_version": CHECKPOINT_FORMAT_VERSION,
            "model_kind": "semantic_only_classifier",
            "saved_at": datetime.now(UTC).isoformat(),
            "encoder_config": asdict(model.encoder_config),
            "classifier_hidden_dimension": model.classifier_hidden_dimension,
            "vocab_fingerprint": vocab_fingerprint(),
            "extra": extra_metadata or {},
        }
        metadata_path.write_text(json.dumps(metadata, indent=2))

    def load_model(self, path: Path) -> tuple[SemanticOnlyModel, dict[str, Any]]:
        path = Path(path)
        weights_path = path.with_suffix(".pt")
        metadata_path = path.with_suffix(".json")

        if not weights_path.exists() or not metadata_path.exists():
            raise SemanticError(SemanticErrorCode.INVALID_CHECKPOINT, f"no checkpoint found at '{path}'")

        try:
            metadata: dict[str, Any] = json.loads(metadata_path.read_text())
        except ValueError as exc:
            raise SemanticError(SemanticErrorCode.INVALID_CHECKPOINT, f"checkpoint metadata is not valid JSON: {exc}") from exc

        if metadata.get("format_version") != CHECKPOINT_FORMAT_VERSION:
            raise SemanticError(
                SemanticErrorCode.INVALID_CHECKPOINT,
                f"unsupported checkpoint format version {metadata.get('format_version')!r} "
                f"(this build supports {CHECKPOINT_FORMAT_VERSION})",
            )
        if metadata.get("model_kind") != "semantic_only_classifier":
            raise SemanticError(
                SemanticErrorCode.INVALID_CHECKPOINT,
                f"checkpoint at '{path}' is not a semantic_only_classifier checkpoint (model_kind={metadata.get('model_kind')!r})",
            )
        if metadata.get("vocab_fingerprint") != vocab_fingerprint():
            raise SemanticError(
                SemanticErrorCode.INVALID_CHECKPOINT,
                "checkpoint was trained against a different tokenizer vocabulary than this build's — "
                "the character set was reordered or resized since this checkpoint was saved",
            )

        raw_config = dict(metadata.get("encoder_config") or {})
        try:
            encoder_config = SemanticEncoderConfig(**raw_config)
        except TypeError as exc:
            raise SemanticError(SemanticErrorCode.INVALID_CHECKPOINT, f"checkpoint config is malformed: {exc}") from exc

        classifier_hidden_dimension = metadata.get("classifier_hidden_dimension")
        if not isinstance(classifier_hidden_dimension, int):
            raise SemanticError(SemanticErrorCode.INVALID_CHECKPOINT, "checkpoint is missing classifier_hidden_dimension")

        model = SemanticOnlyModel(encoder_config, classifier_hidden_dimension=classifier_hidden_dimension)
        try:
            state_dict = torch.load(weights_path, weights_only=True, map_location="cpu")
        except Exception as exc:  # deliberately broad: any load failure means an invalid checkpoint, not a specific expected case
            raise SemanticError(SemanticErrorCode.INVALID_CHECKPOINT, f"could not load checkpoint weights: {exc}") from exc

        try:
            model.load_state_dict(state_dict)
        except RuntimeError as exc:
            raise SemanticError(
                SemanticErrorCode.CONFIG_MISMATCH,
                f"checkpoint weights don't match the architecture described by its own saved config: {exc}",
            ) from exc

        model.eval()
        return model, metadata
