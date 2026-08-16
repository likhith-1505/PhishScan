from __future__ import annotations

import pytest

from domain.errors import InvalidUrlError
from ml.semantic.embedding import SemanticEmbeddingResult, SemanticPredictionResult
from ml.semantic.inference import SemanticUrlInferenceService
from ml.semantic.model import SemanticEncoderConfig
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
