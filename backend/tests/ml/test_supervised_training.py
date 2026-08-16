from __future__ import annotations

import pytest

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.dataset.labels import Label
from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.supervised_training import (
    GraphOnlyTrainer,
    SupervisedTrainingConfig,
    _class_weights,
)
from tests.ml.conftest import make_domain_node, make_edge, make_ip_node
from tests.ml.dataset.conftest import make_graph_sample


def _graph(domain: str, n_ips: int = 1) -> InfrastructureGraph:
    ips = [make_ip_node(f"10.0.0.{i}") for i in range(n_ips)]
    edges = [make_edge(f"domain:{domain}", f"ip:10.0.0.{i}", EdgeType.RESOLVES_TO) for i in range(n_ips)]
    return InfrastructureGraph(nodes=[make_domain_node(domain, is_subject=True), *ips], edges=edges)


def _balanced_samples(n_per_class: int = 3):  # type: ignore[no-untyped-def]
    samples = []
    for i in range(n_per_class):
        samples.append(
            make_graph_sample(
                sample_id=f"phish-{i}", target_domain=f"phish{i}.example", graph=_graph(f"phish{i}.example", 2), label=Label.PHISHING
            )
        )
        samples.append(
            make_graph_sample(
                sample_id=f"legit-{i}", target_domain=f"legit{i}.example", graph=_graph(f"legit{i}.example", 1), label=Label.LEGITIMATE
            )
        )
    return samples


class TestClassWeights:
    def test_balanced_classes_get_equal_weight(self) -> None:
        weights = _class_weights([Label.PHISHING, Label.LEGITIMATE])
        assert weights == (1.0, 1.0)

    def test_rare_class_gets_a_higher_weight(self) -> None:
        legitimate_weight, phishing_weight = _class_weights([Label.LEGITIMATE] * 9 + [Label.PHISHING])
        assert phishing_weight > legitimate_weight

    def test_missing_a_class_raises(self) -> None:
        with pytest.raises(GraphSAGEError) as excinfo:
            _class_weights([Label.LEGITIMATE, Label.LEGITIMATE])
        assert excinfo.value.code is GraphSAGEErrorCode.EMPTY_GRAPH


class TestGraphOnlyTrainerFit:
    def test_trains_without_crashing_and_produces_a_model(self) -> None:
        trainer = GraphOnlyTrainer(
            encoder_config=GraphSAGEConfig(seed=7, embedding_dimension=8),
            training_config=SupervisedTrainingConfig(random_seed=7, epochs=3, batch_size=4, early_stopping=False),
        )
        samples = _balanced_samples()

        result = trainer.train(samples)

        assert result.model is not None
        assert len(result.epoch_history) == 3
        assert all(e.train_loss >= 0 for e in result.epoch_history)

    def test_empty_training_set_raises(self) -> None:
        trainer = GraphOnlyTrainer()
        with pytest.raises(GraphSAGEError) as excinfo:
            trainer.train([])
        assert excinfo.value.code is GraphSAGEErrorCode.EMPTY_GRAPH

    def test_early_stopping_halts_before_configured_epochs_when_validation_stagnates(self) -> None:
        trainer = GraphOnlyTrainer(
            encoder_config=GraphSAGEConfig(seed=3, embedding_dimension=8),
            training_config=SupervisedTrainingConfig(
                random_seed=3, epochs=50, batch_size=4, early_stopping=True, patience=2, learning_rate=0.0
            ),
        )
        # learning_rate=0.0 guarantees the validation loss never improves,
        # so early stopping must trigger well before 50 epochs.
        samples = _balanced_samples()
        validation = _balanced_samples()

        result = trainer.train(samples, validation)

        assert result.stopped_early is True
        assert len(result.epoch_history) < 50

    def test_reproducible_with_the_same_seed(self) -> None:
        samples = _balanced_samples()
        config = lambda: SupervisedTrainingConfig(random_seed=42, epochs=2, batch_size=4, early_stopping=False)  # noqa: E731

        trainer_a = GraphOnlyTrainer(encoder_config=GraphSAGEConfig(seed=42, embedding_dimension=8), training_config=config())
        trainer_b = GraphOnlyTrainer(encoder_config=GraphSAGEConfig(seed=42, embedding_dimension=8), training_config=config())

        result_a = trainer_a.train(samples)
        result_b = trainer_b.train(samples)

        assert [e.train_loss for e in result_a.epoch_history] == [e.train_loss for e in result_b.epoch_history]

    def test_validation_set_is_used_for_checkpoint_selection(self) -> None:
        trainer = GraphOnlyTrainer(
            encoder_config=GraphSAGEConfig(seed=5, embedding_dimension=8),
            training_config=SupervisedTrainingConfig(random_seed=5, epochs=4, batch_size=4, early_stopping=False),
        )
        samples = _balanced_samples()
        validation = _balanced_samples()

        result = trainer.train(samples, validation)

        assert all(e.validation_loss is not None for e in result.epoch_history)
        assert 1 <= result.best_epoch <= 4
