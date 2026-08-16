"""`SemanticOnlyModel` — a `SemanticUrlEncoder` plus a small classification
head, used **only** to measure how much predictive signal the URL string
itself carries (this milestone's research question — see this package's
`__init__.py`).

This is not, and must never be mistaken for, PhishScan's eventual detector:
it consumes only the `url_embedding` produced from the normalized URL
string. It never sees infrastructure/graph features, DNS/RDAP/certificate/
ASN data, or the label as an input feature. Naming mirrors
`ml.graphsage.classifier.GraphOnlyModel` deliberately — `SemanticOnlyModel`,
not `PhishingClassifier` or anything that could be confused for a shipped
product component.
"""

from __future__ import annotations

import torch
import torch.nn as nn

from ml.semantic.input import SemanticBatch
from ml.semantic.model import SemanticEncoderConfig, SemanticUrlEncoder


class SemanticOnlyClassifier(nn.Module):
    """A small MLP head over a fixed-size `url_embedding`. Outputs a single
    raw logit — never a probability, never a "confidence" (see
    `SemanticOnlyModel.predict_proba` for where the sigmoid happens)."""

    def __init__(self, embedding_dimension: int, hidden_dimension: int = 16) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(embedding_dimension, hidden_dimension),
            nn.ReLU(),
            nn.Linear(hidden_dimension, 1),
        )

    def forward(self, embedding: torch.Tensor) -> torch.Tensor:
        return self.net(embedding).squeeze(-1)  # type: ignore[no-any-return]  # nn.Sequential.__call__ is untyped (returns Any)


class SemanticOnlyModel(nn.Module):
    """`SemanticUrlEncoder` + `SemanticOnlyClassifier`, trained end-to-end
    (see `training.py::SemanticOnlyTrainer`). `forward()` returns a raw
    `semantic_logit`; `predict_proba()` returns a `[0, 1]`
    `semantic_probability` — never called a "confidence" until this or a
    later milestone specifically evaluates calibration (see this package's
    `__init__.py`)."""

    def __init__(self, encoder_config: SemanticEncoderConfig, *, classifier_hidden_dimension: int = 16) -> None:
        super().__init__()
        self.encoder_config = encoder_config
        self.classifier_hidden_dimension = classifier_hidden_dimension
        self.encoder = SemanticUrlEncoder(encoder_config)
        self.classifier = SemanticOnlyClassifier(encoder_config.embedding_dimension, classifier_hidden_dimension)

    def forward(self, batch: SemanticBatch) -> torch.Tensor:
        embedding = self.encoder(batch)
        return self.classifier(embedding)  # type: ignore[no-any-return]  # nn.Module.__call__ is untyped (returns Any)

    def predict_proba(self, batch: SemanticBatch) -> torch.Tensor:
        """`[batch_size]` semantic probabilities. Runs under
        `torch.no_grad()`, appropriate for evaluation/inference rather than
        training."""
        self.eval()
        with torch.no_grad():
            logits = self.forward(batch)
            return torch.sigmoid(logits)
