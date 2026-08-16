"""`GraphSAGETrainer` — trains a `GraphSAGE` model's weights.

Dataset loading (PhishTank, OpenPhish, or anything else) is deliberately
*not* this module's job — `TrainingSample` is a plain container the caller
fills in from wherever it gets graphs, reference times, and (optionally)
labels; nothing in this file knows or cares where those came from.

WHY THE LOSS DOESN'T USE LABELS
=================================
`TrainingSample.label` exists so this trainer's interface already has the
shape a future supervised fine-tuning milestone will need — but this
milestone is representation learning, not classification (see this
package's `__init__.py`: no phishing probability, no fusion gate here), and
the leakage-prevention policy (`features.py`'s LEAKAGE POLICY section) is
strongest when stated simply: labels never influence a learned parameter at
this stage, full stop, not just "the input features don't encode them."

So the actual training objective is the *unsupervised* GraphSAGE proximity
loss from Hamilton, Ying & Leskovec (2017), adapted for a batch of several
small, disjoint per-investigation graphs rather than one large shared graph
(the setting this project's data actually comes in): for each sample's
target embedding, the positive context is the mean embedding of its
directly-connected neighbours within the *same* graph; the negative context
is the target embedding of a different, randomly chosen sample in the same
training batch. `labels_provided` is recorded in `TrainingMetadata` purely
for transparency about what was *available*, never what was *used*.

A sample with zero neighbours contributes no proximity term (there's no
positive pair to form) but is still embedded and still eligible as another
sample's negative context — this is handled explicitly, not silently
dropped from the batch.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

import torch
import torch.nn.functional as F

from domain.infrastructure.models import InfrastructureGraph
from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInput, GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGE, GraphSAGEConfig
from ml.graphsage.seeding import seed_everything


@dataclass(frozen=True)
class TrainingSample:
    graph: InfrastructureGraph
    reference_time: datetime
    label: bool | None = None
    """Accepted for interface forward-compatibility with a future
    supervised milestone — not read by this trainer's loss function. See
    module docstring."""


@dataclass(frozen=True)
class TrainingMetadata:
    epochs: int
    sample_count: int
    labels_provided: int
    final_loss: float
    seed: int
    config: GraphSAGEConfig


@dataclass(frozen=True)
class TrainingResult:
    model: GraphSAGE
    metadata: TrainingMetadata


def _target_neighbor_indices(graph_input: GraphSAGEInput) -> list[int]:
    """The target's directly-connected neighbour indices in the same graph
    — a purely structural lookup, independent of any embedding values."""
    target = graph_input.target_index
    neighbor_indices: set[int] = set()
    sources = graph_input.edge_index[0].tolist()
    targets = graph_input.edge_index[1].tolist()
    for source, dest in zip(sources, targets, strict=True):
        if source == target:
            neighbor_indices.add(dest)
        elif dest == target:
            neighbor_indices.add(source)
    return sorted(neighbor_indices)


def _positive_context(graph_input: GraphSAGEInput, all_embeddings: torch.Tensor) -> torch.Tensor | None:
    """Mean embedding of the target's directly-connected neighbours in the
    same graph, or `None` if it has none (see module docstring)."""
    neighbor_indices = _target_neighbor_indices(graph_input)
    if not neighbor_indices:
        return None
    index = torch.tensor(neighbor_indices, dtype=torch.long)
    return all_embeddings.index_select(0, index).mean(dim=0)


class GraphSAGETrainer:
    def __init__(
        self,
        *,
        feature_encoder: GraphFeatureEncoder | None = None,
        input_builder: GraphSAGEInputBuilder | None = None,
        config: GraphSAGEConfig | None = None,
    ) -> None:
        self._config = config or GraphSAGEConfig()
        self._feature_encoder = feature_encoder or GraphFeatureEncoder(hash_buckets=self._config.hash_buckets)
        self._input_builder = input_builder or GraphSAGEInputBuilder()

    def train(
        self,
        samples: list[TrainingSample],
        *,
        epochs: int = 5,
        learning_rate: float = 0.01,
    ) -> TrainingResult:
        """Train a fresh `GraphSAGE` model on `samples`.

        Deliberately few epochs by default — this milestone establishes the
        correct architectural baseline, not a tuned model (see this
        package's `__init__.py`). Every epoch runs the *same* fixed batch of
        `samples`; there is no dataset shuffling/splitting here because
        there is no dataset here, only whatever the caller passed in.
        """
        if not samples:
            raise GraphSAGEError(GraphSAGEErrorCode.EMPTY_GRAPH, "no training samples provided")

        seed_everything(self._config.seed)
        model = GraphSAGE(self._config)
        optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate)

        graph_inputs = [
            self._input_builder.build(self._feature_encoder.encode_graph(sample.graph, sample.reference_time))
            for sample in samples
        ]

        has_any_neighbor = any(_target_neighbor_indices(gi) for gi in graph_inputs)
        if not has_any_neighbor and len(graph_inputs) < 2:
            # Neither a positive pair (a neighbour) nor a negative pair
            # (another sample) is possible — there is nothing for an
            # unsupervised proximity loss to compare, for any sample.
            raise GraphSAGEError(
                GraphSAGEErrorCode.EMPTY_GRAPH,
                "training needs at least one sample with a neighbour, or at least two samples",
            )

        model.train()
        final_loss = 0.0
        for _epoch in range(epochs):
            optimizer.zero_grad()
            all_embeddings = [model.forward(gi) for gi in graph_inputs]
            loss = self._batch_loss(graph_inputs, all_embeddings)
            loss.backward()  # type: ignore[no-untyped-call]  # torch.Tensor.backward is dynamically generated; mypy can't see its signature
            optimizer.step()
            final_loss = float(loss.item())

        model.eval()
        return TrainingResult(
            model=model,
            metadata=TrainingMetadata(
                epochs=epochs,
                sample_count=len(samples),
                labels_provided=sum(1 for s in samples if s.label is not None),
                final_loss=final_loss,
                seed=self._config.seed,
                config=self._config,
            ),
        )

    def _batch_loss(self, graph_inputs: list[GraphSAGEInput], all_embeddings: list[torch.Tensor]) -> torch.Tensor:
        sample_count = len(graph_inputs)
        losses: list[torch.Tensor] = []

        for i, (graph_input, embeddings) in enumerate(zip(graph_inputs, all_embeddings, strict=True)):
            target_embedding = embeddings[graph_input.target_index]
            positive = _positive_context(graph_input, embeddings)

            sample_losses: list[torch.Tensor] = []
            if positive is not None:
                positive_score = torch.dot(target_embedding, positive)
                sample_losses.append(-F.logsigmoid(positive_score))

            other_indices = [j for j in range(sample_count) if j != i]
            if other_indices:
                negative_j = other_indices[int(torch.randint(len(other_indices), (1,)).item())]
                negative_target = all_embeddings[negative_j][graph_inputs[negative_j].target_index]
                negative_score = torch.dot(target_embedding, negative_target)
                sample_losses.append(-F.logsigmoid(-negative_score))

            if sample_losses:
                losses.append(torch.stack(sample_losses).sum())

        if not losses:
            raise GraphSAGEError(
                GraphSAGEErrorCode.EMPTY_GRAPH, "no sample in the batch produced a usable positive or negative pair"
            )
        return torch.stack(losses).mean()
