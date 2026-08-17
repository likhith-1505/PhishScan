"""`PredictionRow` — one row per test sample both modalities evaluated,
the machine-readable artifact (`comparison_predictions.jsonl`) this
milestone exists to produce: the future input to a fusion experiment,
without needing to recompute either model's inference.

Built only over the **joint** subset (see `coverage.py`) — a row with a
missing graph or semantic probability wouldn't be usable as fusion input
anyway, and this milestone doesn't invent a placeholder value for one.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from ml.dataset.cold_start import ColdStartGroup
from ml.dataset.labels import Label


@dataclass(frozen=True)
class PredictionRow:
    sample_id: str
    target_domain: str
    label: Label
    graph_probability: float
    semantic_probability: float
    graph_prediction: bool
    semantic_prediction: bool
    graph_context_group: ColdStartGroup
    url_length: int
    semantic_truncated: bool


def write_predictions_jsonl(path: Path, rows: list[PredictionRow]) -> None:
    """One JSON object per line — deliberately not a single JSON array, so
    the file can be read/appended/streamed a row at a time by a future
    fusion experiment without loading the whole thing into memory first.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as handle:
        for row in rows:
            payload = asdict(row)
            payload["label"] = row.label.value
            payload["graph_context_group"] = row.graph_context_group.value
            handle.write(json.dumps(payload) + "\n")


def read_predictions_jsonl(path: Path) -> list[PredictionRow]:
    rows: list[PredictionRow] = []
    with Path(path).open() as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            payload = json.loads(line)
            rows.append(
                PredictionRow(
                    sample_id=payload["sample_id"],
                    target_domain=payload["target_domain"],
                    label=Label(payload["label"]),
                    graph_probability=payload["graph_probability"],
                    semantic_probability=payload["semantic_probability"],
                    graph_prediction=payload["graph_prediction"],
                    semantic_prediction=payload["semantic_prediction"],
                    graph_context_group=ColdStartGroup(payload["graph_context_group"]),
                    url_length=payload["url_length"],
                    semantic_truncated=payload["semantic_truncated"],
                )
            )
    return rows
