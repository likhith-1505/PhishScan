"""Save/load round trip for `GraphOnlyModel` via `GraphSAGEModelStore` —
the classifier-specific extension to the store already exercised for plain
`GraphSAGE` encoders in `test_model_store.py`.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import torch

from ml.graphsage.classifier import GraphOnlyModel
from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.model_store import GraphSAGEModelStore
from ml.graphsage.seeding import seed_everything
from tests.ml.conftest import REFERENCE_TIME


class TestClassifierRoundTrip:
    def test_save_then_load_reproduces_predictions(self, tmp_path: Path, simple_graph) -> None:  # type: ignore[no-untyped-def]
        seed_everything(11)
        model = GraphOnlyModel(GraphSAGEConfig(embedding_dimension=8), classifier_hidden_dimension=6)
        model.eval()

        encoded = GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME)
        graph_input = GraphSAGEInputBuilder().build(encoded)
        original_probability = model.predict_proba(graph_input)

        store = GraphSAGEModelStore()
        checkpoint_path = tmp_path / "graph_only_model"
        store.save_classifier(model, checkpoint_path, extra_metadata={"note": "test checkpoint"})

        loaded_model, metadata = store.load_classifier(checkpoint_path)
        loaded_probability = loaded_model.predict_proba(graph_input)

        assert torch.allclose(original_probability, loaded_probability, atol=1e-6)
        assert metadata["model_kind"] == "graph_only_classifier"
        assert metadata["extra"]["note"] == "test checkpoint"

    def test_load_missing_checkpoint_raises(self, tmp_path: Path) -> None:
        store = GraphSAGEModelStore()
        with pytest.raises(GraphSAGEError) as excinfo:
            store.load_classifier(tmp_path / "nonexistent")
        assert excinfo.value.code is GraphSAGEErrorCode.INVALID_CHECKPOINT

    def test_load_model_rejects_a_classifier_checkpoint(self, tmp_path: Path) -> None:
        """`load_model` (the plain-encoder loader) must refuse a
        `graph_only_classifier` checkpoint rather than silently
        misinterpreting it — `model_kind` is only checked by
        `load_classifier`, so this documents the asymmetry rather than
        pretending both loaders are interchangeable."""
        model = GraphOnlyModel(GraphSAGEConfig(embedding_dimension=8))
        store = GraphSAGEModelStore()
        checkpoint_path = tmp_path / "classifier_checkpoint"
        store.save_classifier(model, checkpoint_path)

        with pytest.raises(Exception):  # noqa: B017, PT011 — either a GraphSAGEError or a state_dict mismatch is acceptable
            store.load_model(checkpoint_path)

    def test_load_classifier_rejects_a_plain_encoder_checkpoint(self, tmp_path: Path) -> None:
        from ml.graphsage.model import GraphSAGE

        seed_everything(1)
        encoder = GraphSAGE(GraphSAGEConfig(embedding_dimension=8))
        store = GraphSAGEModelStore()
        checkpoint_path = tmp_path / "encoder_checkpoint"
        store.save_model(encoder, checkpoint_path)

        with pytest.raises(GraphSAGEError) as excinfo:
            store.load_classifier(checkpoint_path)
        assert excinfo.value.code is GraphSAGEErrorCode.INVALID_CHECKPOINT

    def test_reconstructed_architecture_matches_the_saved_config(self, tmp_path: Path) -> None:
        seed_everything(1)
        model = GraphOnlyModel(GraphSAGEConfig(embedding_dimension=12, hidden_dimension=20), classifier_hidden_dimension=9)
        store = GraphSAGEModelStore()
        checkpoint_path = tmp_path / "arch_checkpoint"
        store.save_classifier(model, checkpoint_path)

        loaded_model, _ = store.load_classifier(checkpoint_path)

        assert loaded_model.encoder_config.embedding_dimension == 12
        assert loaded_model.classifier_hidden_dimension == 9
