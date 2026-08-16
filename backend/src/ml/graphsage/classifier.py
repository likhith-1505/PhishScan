"""`GraphOnlyModel` — a `GraphSAGE` encoder plus a small classification
head, used **only** to evaluate whether the graph representation on its own
carries predictive signal (this milestone's research question — see
`ml/dataset/__init__.py` and `backend/README.md`).

This is explicitly not, and must never be mistaken for, PhishScan's
eventual detector: it consumes the GraphSAGE target embedding and nothing
else. It never sees URL lexical features, a Transformer/semantic embedding,
page content, or the label as an input feature. The name is deliberate —
`GraphOnlyModel`/`GraphOnlyClassifier`, not `PhishingClassifier` or
anything that could be confused for a shipped product component.
"""

from __future__ import annotations

import torch
import torch.nn as nn

from ml.graphsage.input_builder import GraphSAGEInput
from ml.graphsage.model import GraphSAGE, GraphSAGEConfig


class GraphOnlyClassifier(nn.Module):
    """A small MLP head over a fixed-size GraphSAGE embedding. Outputs a
    single raw logit — never a probability, never a "confidence" (see
    `GraphOnlyModel.predict_proba` for where the sigmoid actually happens,
    and `ml/graphsage/embedding.py`'s naming convention this follows)."""

    def __init__(self, embedding_dimension: int, hidden_dimension: int = 16) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(embedding_dimension, hidden_dimension),
            nn.ReLU(),
            nn.Linear(hidden_dimension, 1),
        )

    def forward(self, embedding: torch.Tensor) -> torch.Tensor:
        return self.net(embedding).squeeze(-1)  # type: ignore[no-any-return]  # nn.Sequential.__call__ is untyped (returns Any)


class GraphOnlyModel(nn.Module):
    """`GraphSAGE` encoder (`ml/graphsage/model.py`) + `GraphOnlyClassifier`
    head, trained end-to-end (see `ml.graphsage.supervised_training.GraphOnlyTrainer`).
    `forward()` returns a raw logit for the target domain; use
    `predict_proba` for a `[0, 1]` probability, and see `ml.graphsage.threshold`
    for turning a probability into a decision.
    """

    def __init__(self, encoder_config: GraphSAGEConfig, *, classifier_hidden_dimension: int = 16) -> None:
        super().__init__()
        self.encoder_config = encoder_config
        self.classifier_hidden_dimension = classifier_hidden_dimension
        self.encoder = GraphSAGE(encoder_config)
        self.classifier = GraphOnlyClassifier(encoder_config.embedding_dimension, classifier_hidden_dimension)

    def forward(
        self,
        graph_input: GraphSAGEInput,
        *,
        sample: bool = True,
        generator: torch.Generator | None = None,
    ) -> torch.Tensor:
        embedding = self.encoder.embed_target(graph_input, sample=sample, generator=generator)
        return self.classifier(embedding)  # type: ignore[no-any-return]  # nn.Module.__call__ is untyped (returns Any)

    def predict_proba(self, graph_input: GraphSAGEInput) -> torch.Tensor:
        """A `[0, 1]` scalar tensor — a graph-only phishing *probability*,
        never called a "confidence" (see module docstring). Runs
        deterministically (`sample=False`) and under `torch.no_grad()`,
        appropriate for evaluation/inference rather than training.
        """
        self.eval()
        with torch.no_grad():
            logit = self.forward(graph_input, sample=False)
            return torch.sigmoid(logit)
