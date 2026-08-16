"""`GraphSAGEModelStore` — safe, explicit, versioned model persistence.

A checkpoint is two files, both written next to `path` with fixed
extensions:

  <path>.pt    the model's `state_dict()` only — a plain dict of tensors,
               nothing else. Loaded with `torch.load(..., weights_only=True)`,
               PyTorch's safe-loading mode that refuses to unpickle anything
               beyond tensors/basic containers. We never save or load a
               full pickled `nn.Module` object, which is the genuinely
               unsafe pattern (arbitrary code execution on load) this
               deliberately avoids.
  <path>.json  human-readable metadata: format version, the exact
               `GraphSAGEConfig` needed to reconstruct the architecture
               before the weights can be loaded into it, a save timestamp,
               and whatever caller-supplied `extra` metadata was given
               (e.g. training sample count — never labels or raw graph
               data).

MODEL VERSIONING
==================
`CHECKPOINT_FORMAT_VERSION` (currently 1) versions the *file format*
(what's in the JSON, how the two files relate) — not the model
architecture itself, which is fully described by the saved `GraphSAGEConfig`
and reconstructed from it on load. A future format change bumps this
constant and `load_model` rejects anything it doesn't recognize rather than
guessing.

No trained checkpoint is committed to this repository — see
`backend/.gitignore` and `backend/README.md`. Tests exercise the full
save/load round trip against a tiny, freshly-initialized model written to a
temporary directory (`tests/ml/test_model_store.py`), never a committed
artifact.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import torch

from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.model import GraphSAGE, GraphSAGEConfig

CHECKPOINT_FORMAT_VERSION = 1


class GraphSAGEModelStore:
    def save_model(self, model: GraphSAGE, path: Path, *, extra_metadata: dict[str, Any] | None = None) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        weights_path = path.with_suffix(".pt")
        metadata_path = path.with_suffix(".json")

        torch.save(model.state_dict(), weights_path)

        metadata = {
            "format_version": CHECKPOINT_FORMAT_VERSION,
            "saved_at": datetime.now(UTC).isoformat(),
            "config": asdict(model.config),
            "extra": extra_metadata or {},
        }
        metadata_path.write_text(json.dumps(metadata, indent=2))

    def load_model(self, path: Path) -> tuple[GraphSAGE, dict[str, Any]]:
        path = Path(path)
        weights_path = path.with_suffix(".pt")
        metadata_path = path.with_suffix(".json")

        if not weights_path.exists() or not metadata_path.exists():
            raise GraphSAGEError(GraphSAGEErrorCode.INVALID_CHECKPOINT, f"no checkpoint found at '{path}'")

        try:
            metadata: dict[str, Any] = json.loads(metadata_path.read_text())
        except ValueError as exc:
            raise GraphSAGEError(GraphSAGEErrorCode.INVALID_CHECKPOINT, f"checkpoint metadata is not valid JSON: {exc}") from exc

        if metadata.get("format_version") != CHECKPOINT_FORMAT_VERSION:
            raise GraphSAGEError(
                GraphSAGEErrorCode.INVALID_CHECKPOINT,
                f"unsupported checkpoint format version {metadata.get('format_version')!r} "
                f"(this build supports {CHECKPOINT_FORMAT_VERSION})",
            )

        raw_config = dict(metadata.get("config") or {})
        if "fanout_per_layer" in raw_config:
            # JSON has no tuple type — round-trips as a list; GraphSAGEConfig
            # expects a tuple (see model.py).
            raw_config["fanout_per_layer"] = tuple(raw_config["fanout_per_layer"])
        try:
            config = GraphSAGEConfig(**raw_config)
        except TypeError as exc:
            raise GraphSAGEError(GraphSAGEErrorCode.INVALID_CHECKPOINT, f"checkpoint config is malformed: {exc}") from exc

        model = GraphSAGE(config)
        try:
            state_dict = torch.load(weights_path, weights_only=True, map_location="cpu")
        except Exception as exc:  # deliberately broad: any load failure means an invalid checkpoint, not a specific expected case
            raise GraphSAGEError(GraphSAGEErrorCode.INVALID_CHECKPOINT, f"could not load checkpoint weights: {exc}") from exc

        try:
            model.load_state_dict(state_dict)
        except RuntimeError as exc:
            raise GraphSAGEError(
                GraphSAGEErrorCode.CONFIG_MISMATCH,
                f"checkpoint weights don't match the architecture described by its own saved config: {exc}",
            ) from exc

        model.eval()
        return model, metadata
