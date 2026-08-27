"""`SemanticUrlInferenceService` — produces a `SemanticEmbeddingResult`/
`SemanticPredictionResult` for one URL.

Dependency direction, exactly as this milestone's spec requires:

    raw URL string
        -> services.investigation.url_normalization.normalize_url  (reused, not reimplemented)
        -> ml.semantic.tokenizer.CharTokenizer
        -> ml.semantic.input.SemanticInputBuilder
        -> ml.semantic.model.SemanticUrlEncoder / classifier.SemanticOnlyModel
        -> SemanticEmbeddingResult / SemanticPredictionResult

This module — and every other module in `ml/semantic/` — has no idea DNS,
RDAP, crt.sh, ASN, an infrastructure graph, or GraphSAGE exist. The one
deliberate, documented exception is `normalize_url` itself: a pure,
side-effect-free string function this milestone's spec explicitly requires
reusing rather than reimplementing (see `ml/semantic/__init__.py`).
"""

from __future__ import annotations

import time
from typing import Any

import torch

from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.embedding import SemanticEmbeddingResult, SemanticPredictionResult
from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.seeding import seed_everything
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig
from services.investigation.url_normalization import normalize_url


class SemanticUrlInferenceService:
    def __init__(
        self,
        *,
        encoder_config: SemanticEncoderConfig | None = None,
        classifier_hidden_dimension: int = 16,
        model: SemanticOnlyModel | None = None,
        tokenizer: CharTokenizer | None = None,
        input_builder: SemanticInputBuilder | None = None,
    ) -> None:
        # When a trained model is supplied it is authoritative about the
        # input shape it expects: its position-embedding table is sized to
        # its own `max_sequence_length`, so the tokenizer/batch-builder MUST
        # match. Deriving `encoder_config` from the model rather than a
        # separate default (256) is what stops a reloaded non-default
        # checkpoint from either crashing in `position_embedding` (model
        # shorter than 256) or silently seeing only the first 255 characters
        # while its table has room for more (model longer than 256), with
        # `truncated`/`original_length` then measured against the wrong
        # budget. An explicitly-passed `encoder_config` that disagrees with
        # the model is a caller mistake, reported rather than papered over.
        if model is not None:
            if encoder_config is not None and encoder_config.max_sequence_length != model.encoder_config.max_sequence_length:
                raise SemanticError(
                    SemanticErrorCode.CONFIG_MISMATCH,
                    f"encoder_config.max_sequence_length ({encoder_config.max_sequence_length}) does not match the "
                    f"supplied model's ({model.encoder_config.max_sequence_length}) — the tokenizer and the model's "
                    "position embedding must agree",
                )
            self._encoder_config = model.encoder_config
        else:
            self._encoder_config = encoder_config or SemanticEncoderConfig()
        self._classifier_hidden_dimension = classifier_hidden_dimension
        tokenizer_config = CharTokenizerConfig(max_sequence_length=self._encoder_config.max_sequence_length)
        self._tokenizer = tokenizer or CharTokenizer(tokenizer_config)
        self._input_builder = input_builder or SemanticInputBuilder(tokenizer_config)
        self._default_model = model

    def _resolve_model(self, model: SemanticOnlyModel | None) -> SemanticOnlyModel:
        if model is not None:
            self._require_matching_sequence_length(model)
            return model
        if self._default_model is not None:
            return self._default_model
        # No trained checkpoint supplied anywhere — construct a freshly
        # initialized, deterministically seeded model rather than raising,
        # the same convention `GraphSAGEInferenceService` uses. The output
        # is structurally valid but carries no learned signal until a real
        # trained checkpoint is supplied.
        seed_everything(self._encoder_config.seed)
        self._default_model = SemanticOnlyModel(self._encoder_config, classifier_hidden_dimension=self._classifier_hidden_dimension)
        return self._default_model

    def _require_matching_sequence_length(self, model: SemanticOnlyModel) -> None:
        expected = self._encoder_config.max_sequence_length
        actual = model.encoder_config.max_sequence_length
        if actual != expected:
            raise SemanticError(
                SemanticErrorCode.CONFIG_MISMATCH,
                f"per-call model expects max_sequence_length={actual} but this service tokenizes/pads to {expected} — "
                "construct a SemanticUrlInferenceService for that model instead of overriding per call",
            )

    def encode(self, url: str, *, model: SemanticOnlyModel | None = None) -> SemanticEmbeddingResult:
        normalized = normalize_url(url)
        tokenized = self._tokenizer.encode(normalized.canonical)
        batch = self._input_builder.build([tokenized])

        resolved_model = self._resolve_model(model)
        resolved_model.eval()
        with torch.no_grad():
            embedding = resolved_model.encoder(batch)[0]

        return SemanticEmbeddingResult(
            url=url,
            normalized_url=normalized.canonical,
            embedding=[float(v) for v in embedding.tolist()],
            truncated=tokenized.truncated,
            original_length=tokenized.original_length,
        )

    def predict(self, url: str, *, model: SemanticOnlyModel | None = None) -> SemanticPredictionResult:
        started = time.monotonic()
        normalized = normalize_url(url)
        tokenized = self._tokenizer.encode(normalized.canonical)
        batch = self._input_builder.build([tokenized])

        resolved_model = self._resolve_model(model)
        probability = float(resolved_model.predict_proba(batch)[0].item())

        duration_ms = round((time.monotonic() - started) * 1000, 3)
        metadata: dict[str, Any] = {
            "embedding_dimension": resolved_model.encoder_config.embedding_dimension,
            "max_sequence_length": resolved_model.encoder_config.max_sequence_length,
            "inference_duration_ms": duration_ms,
        }

        return SemanticPredictionResult(
            url=url,
            normalized_url=normalized.canonical,
            semantic_probability=probability,
            truncated=tokenized.truncated,
            original_length=tokenized.original_length,
            metadata=metadata,
        )
