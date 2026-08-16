from __future__ import annotations

import pytest

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.graphsage.errors import GraphSAGEError
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.training import GraphSAGETrainer, TrainingSample
from tests.ml.conftest import REFERENCE_TIME, make_domain_node, make_edge, make_ip_node


def _graph(hostname: str, ip: str) -> InfrastructureGraph:
    return InfrastructureGraph(
        nodes=[make_domain_node(hostname, is_subject=True), make_ip_node(ip)],
        edges=[make_edge(f"domain:{hostname}", f"ip:{ip}", EdgeType.RESOLVES_TO)],
    )


class TestGraphSAGETrainer:
    def test_train_returns_a_model_and_metadata(self) -> None:
        samples = [
            TrainingSample(graph=_graph("a.example", "1.1.1.1"), reference_time=REFERENCE_TIME, label=False),
            TrainingSample(graph=_graph("b.example", "2.2.2.2"), reference_time=REFERENCE_TIME, label=True),
        ]
        trainer = GraphSAGETrainer(config=GraphSAGEConfig(seed=1))

        result = trainer.train(samples, epochs=2)

        assert result.model is not None
        assert result.metadata.epochs == 2
        assert result.metadata.sample_count == 2

    def test_labels_are_recorded_but_not_required(self) -> None:
        samples = [
            TrainingSample(graph=_graph("a.example", "1.1.1.1"), reference_time=REFERENCE_TIME, label=None),
            TrainingSample(graph=_graph("b.example", "2.2.2.2"), reference_time=REFERENCE_TIME, label=None),
        ]
        trainer = GraphSAGETrainer(config=GraphSAGEConfig(seed=1))

        result = trainer.train(samples, epochs=2)

        assert result.metadata.labels_provided == 0

    def test_labels_provided_count_is_accurate(self) -> None:
        samples = [
            TrainingSample(graph=_graph("a.example", "1.1.1.1"), reference_time=REFERENCE_TIME, label=True),
            TrainingSample(graph=_graph("b.example", "2.2.2.2"), reference_time=REFERENCE_TIME, label=False),
            TrainingSample(graph=_graph("c.example", "3.3.3.3"), reference_time=REFERENCE_TIME, label=None),
        ]
        trainer = GraphSAGETrainer(config=GraphSAGEConfig(seed=1))

        result = trainer.train(samples, epochs=1)

        assert result.metadata.labels_provided == 2

    def test_deterministic_given_a_fixed_seed(self) -> None:
        samples = [
            TrainingSample(graph=_graph("a.example", "1.1.1.1"), reference_time=REFERENCE_TIME),
            TrainingSample(graph=_graph("b.example", "2.2.2.2"), reference_time=REFERENCE_TIME),
        ]

        trainer_1 = GraphSAGETrainer(config=GraphSAGEConfig(seed=123))
        trainer_2 = GraphSAGETrainer(config=GraphSAGEConfig(seed=123))

        result_1 = trainer_1.train(samples, epochs=2)
        result_2 = trainer_2.train(samples, epochs=2)

        assert result_1.metadata.final_loss == result_2.metadata.final_loss
        for (name_1, param_1), (name_2, param_2) in zip(
            result_1.model.state_dict().items(), result_2.model.state_dict().items(), strict=True
        ):
            assert name_1 == name_2
            assert param_1.equal(param_2)

    def test_empty_sample_list_raises(self) -> None:
        trainer = GraphSAGETrainer(config=GraphSAGEConfig(seed=1))

        with pytest.raises(GraphSAGEError):
            trainer.train([], epochs=1)

    def test_a_single_sample_with_a_neighbour_can_still_train(self) -> None:
        """One sample, but it has a neighbour — a valid positive pair even without a second sample."""
        samples = [TrainingSample(graph=_graph("solo.example", "1.1.1.1"), reference_time=REFERENCE_TIME)]
        trainer = GraphSAGETrainer(config=GraphSAGEConfig(seed=1))

        result = trainer.train(samples, epochs=2)

        assert result.metadata.sample_count == 1

    def test_returns_a_model_in_eval_mode(self) -> None:
        samples = [
            TrainingSample(graph=_graph("a.example", "1.1.1.1"), reference_time=REFERENCE_TIME),
            TrainingSample(graph=_graph("b.example", "2.2.2.2"), reference_time=REFERENCE_TIME),
        ]
        trainer = GraphSAGETrainer(config=GraphSAGEConfig(seed=1))

        result = trainer.train(samples, epochs=1)

        assert result.model.training is False
