from __future__ import annotations

import json
from pathlib import Path

import pytest
import torch

from domain.infrastructure.models import InfrastructureGraph
from ml.graphsage.errors import GraphSAGEError
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGE, GraphSAGEConfig
from ml.graphsage.model_store import CHECKPOINT_FORMAT_VERSION, GraphSAGEModelStore
from ml.graphsage.seeding import seed_everything
from tests.ml.conftest import REFERENCE_TIME


class TestSaveLoadRoundTrip:
    def test_loaded_weights_are_identical_to_the_saved_model(self, tmp_path: Path) -> None:
        seed_everything(7)
        model = GraphSAGE(GraphSAGEConfig(seed=7))
        model.eval()

        store = GraphSAGEModelStore()
        store.save_model(model, tmp_path / "checkpoint")
        loaded_model, _ = store.load_model(tmp_path / "checkpoint")

        for (name_a, param_a), (name_b, param_b) in zip(
            model.state_dict().items(), loaded_model.state_dict().items(), strict=True
        ):
            assert name_a == name_b
            assert torch.equal(param_a, param_b)

    def test_loaded_model_produces_the_same_embedding(self, tmp_path: Path, simple_graph: InfrastructureGraph) -> None:
        seed_everything(7)
        model = GraphSAGE(GraphSAGEConfig(seed=7))
        model.eval()

        graph_input = GraphSAGEInputBuilder().build(GraphFeatureEncoder().encode_graph(simple_graph, REFERENCE_TIME))
        with torch.no_grad():
            original_embedding = model.embed_target(graph_input, sample=False)

        store = GraphSAGEModelStore()
        store.save_model(model, tmp_path / "checkpoint")
        loaded_model, _ = store.load_model(tmp_path / "checkpoint")

        with torch.no_grad():
            loaded_embedding = loaded_model.embed_target(graph_input, sample=False)

        assert torch.equal(original_embedding, loaded_embedding)

    def test_writes_exactly_two_files(self, tmp_path: Path) -> None:
        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig(seed=1))

        GraphSAGEModelStore().save_model(model, tmp_path / "checkpoint")

        written = sorted(p.name for p in tmp_path.iterdir())
        assert written == ["checkpoint.json", "checkpoint.pt"]

    def test_metadata_records_the_format_version_and_config(self, tmp_path: Path) -> None:
        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig(seed=1, embedding_dimension=12))

        store = GraphSAGEModelStore()
        store.save_model(model, tmp_path / "checkpoint", extra_metadata={"note": "unit test"})
        _, metadata = store.load_model(tmp_path / "checkpoint")

        assert metadata["format_version"] == CHECKPOINT_FORMAT_VERSION
        assert metadata["config"]["embedding_dimension"] == 12
        assert metadata["extra"] == {"note": "unit test"}

    def test_metadata_file_is_plain_readable_json(self, tmp_path: Path) -> None:
        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig(seed=1))
        GraphSAGEModelStore().save_model(model, tmp_path / "checkpoint")

        # No torch/pickle needed to read this file at all.
        parsed = json.loads((tmp_path / "checkpoint.json").read_text())
        assert "format_version" in parsed


class TestLoadFailureModes:
    def test_loading_a_nonexistent_checkpoint_raises(self, tmp_path: Path) -> None:
        with pytest.raises(GraphSAGEError):
            GraphSAGEModelStore().load_model(tmp_path / "does-not-exist")

    def test_loading_a_checkpoint_with_an_unsupported_format_version_raises(self, tmp_path: Path) -> None:
        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig(seed=1))
        store = GraphSAGEModelStore()
        store.save_model(model, tmp_path / "checkpoint")

        metadata_path = tmp_path / "checkpoint.json"
        metadata = json.loads(metadata_path.read_text())
        metadata["format_version"] = 999
        metadata_path.write_text(json.dumps(metadata))

        with pytest.raises(GraphSAGEError):
            store.load_model(tmp_path / "checkpoint")

    def test_loading_malformed_metadata_json_raises(self, tmp_path: Path) -> None:
        seed_everything(1)
        model = GraphSAGE(GraphSAGEConfig(seed=1))
        store = GraphSAGEModelStore()
        store.save_model(model, tmp_path / "checkpoint")

        (tmp_path / "checkpoint.json").write_text("{not valid json")

        with pytest.raises(GraphSAGEError):
            store.load_model(tmp_path / "checkpoint")
