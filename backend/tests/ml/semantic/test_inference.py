from __future__ import annotations

import pytest

from domain.errors import InvalidUrlError
from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.embedding import SemanticEmbeddingResult, SemanticPredictionResult
from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.inference import SemanticUrlInferenceService
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.seeding import seed_everything
from tests.ml.semantic.conftest import LONG_URL


def _service() -> SemanticUrlInferenceService:
    config = SemanticEncoderConfig(max_sequence_length=32, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16, seed=3)
    return SemanticUrlInferenceService(encoder_config=config)


class TestEncode:
    def test_returns_an_embedding_result(self) -> None:
        result = _service().encode("https://example.com/login")
        assert isinstance(result, SemanticEmbeddingResult)
        assert len(result.embedding) == 8
        assert result.normalized_url == "https://example.com/login"
        assert result.truncated is False

    def test_reports_truncation_for_a_long_url(self) -> None:
        result = _service().encode(LONG_URL)
        assert result.truncated is True
        assert result.original_length > 0

    def test_two_calls_with_no_explicit_model_reuse_the_same_default_model(self) -> None:
        """The same lazily-constructed default model is reused across
        calls (not reseeded/reconstructed every time) — otherwise repeated
        calls with the same URL could disagree with each other."""
        service = _service()
        first = service.encode("https://example.com/a")
        second = service.encode("https://example.com/a")
        assert first.embedding == second.embedding

    def test_invalid_url_propagates_the_production_validation_error(self) -> None:
        with pytest.raises(InvalidUrlError):
            _service().encode("not a url")


class TestPredict:
    def test_returns_a_prediction_result_with_probability_in_range(self) -> None:
        result = _service().predict("https://example.com/login")
        assert isinstance(result, SemanticPredictionResult)
        assert 0.0 <= result.semantic_probability <= 1.0

    def test_metadata_is_populated_and_not_authoritative(self) -> None:
        result = _service().predict("https://example.com/login")
        assert "embedding_dimension" in result.metadata
        assert "max_sequence_length" in result.metadata
        assert "inference_duration_ms" in result.metadata

    def test_never_calls_the_probability_a_confidence(self) -> None:
        """Structural check on the result schema itself."""
        assert "confidence" not in SemanticPredictionResult.model_fields
        assert "semantic_probability" in SemanticPredictionResult.model_fields


class TestModelConfigConsistency:
    """A supplied model is authoritative about the input shape it expects —
    its position-embedding table is sized to its own `max_sequence_length`.
    The service must tokenize/pad to match, not to a hardcoded default of
    256 (which crashed in `position_embedding` for a shorter model, or
    silently fed a longer model only 255 characters)."""

    def _model(self, max_sequence_length: int) -> SemanticOnlyModel:
        seed_everything(1)
        model = SemanticOnlyModel(
            SemanticEncoderConfig(
                max_sequence_length=max_sequence_length,
                embedding_dimension=8,
                num_heads=2,
                num_layers=1,
                feed_forward_dimension=16,
                seed=1,
            )
        )
        model.eval()
        return model

    def test_a_shorter_than_default_model_infers_without_crashing(self) -> None:
        service = SemanticUrlInferenceService(model=self._model(32))
        result = service.predict("https://example.com/login")
        assert 0.0 <= result.semantic_probability <= 1.0

    def test_a_longer_than_default_model_uses_its_own_sequence_budget(self) -> None:
        service = SemanticUrlInferenceService(model=self._model(400))
        # ~360 characters — over the default 256 but under this model's 400,
        # so it must NOT be reported as truncated.
        url = "https://example.com/" + "a" * 340
        result = service.encode(url)
        assert result.truncated is False

    def test_explicit_encoder_config_that_disagrees_with_the_model_is_rejected(self) -> None:
        with pytest.raises(SemanticError) as excinfo:
            SemanticUrlInferenceService(
                model=self._model(32), encoder_config=SemanticEncoderConfig(max_sequence_length=64)
            )
        assert excinfo.value.code is SemanticErrorCode.CONFIG_MISMATCH

    def test_per_call_model_with_a_mismatched_sequence_length_is_rejected(self) -> None:
        service = SemanticUrlInferenceService(encoder_config=SemanticEncoderConfig(max_sequence_length=64, seed=1))
        with pytest.raises(SemanticError) as excinfo:
            service.predict("https://example.com/login", model=self._model(32))
        assert excinfo.value.code is SemanticErrorCode.CONFIG_MISMATCH
