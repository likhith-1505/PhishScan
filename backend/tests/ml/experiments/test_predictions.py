from __future__ import annotations

from pathlib import Path

from ml.dataset.cold_start import ColdStartGroup
from ml.dataset.labels import Label
from ml.experiments.predictions import (
    PredictionRow,
    read_predictions_jsonl,
    write_predictions_jsonl,
)


def _row(sample_id: str) -> PredictionRow:
    return PredictionRow(
        sample_id=sample_id,
        target_domain=f"{sample_id}.example",
        label=Label.PHISHING,
        graph_probability=0.7,
        semantic_probability=0.3,
        graph_prediction=True,
        semantic_prediction=False,
        graph_context_group=ColdStartGroup.SPARSE,
        url_length=42,
        semantic_truncated=False,
    )


class TestWriteAndReadPredictionsJsonl:
    def test_round_trip_preserves_all_fields(self, tmp_path: Path) -> None:
        rows = [_row("a"), _row("b")]
        path = tmp_path / "comparison_predictions.jsonl"

        write_predictions_jsonl(path, rows)
        loaded = read_predictions_jsonl(path)

        assert loaded == rows

    def test_one_json_object_per_line(self, tmp_path: Path) -> None:
        path = tmp_path / "predictions.jsonl"
        write_predictions_jsonl(path, [_row("a"), _row("b")])

        lines = [line for line in path.read_text().splitlines() if line.strip()]
        assert len(lines) == 2

    def test_empty_row_list_produces_an_empty_file(self, tmp_path: Path) -> None:
        path = tmp_path / "empty.jsonl"
        write_predictions_jsonl(path, [])
        assert path.read_text() == ""
        assert read_predictions_jsonl(path) == []

    def test_creates_parent_directories(self, tmp_path: Path) -> None:
        path = tmp_path / "nested" / "dir" / "predictions.jsonl"
        write_predictions_jsonl(path, [_row("a")])
        assert path.exists()

    def test_schema_has_the_spec_required_fields(self) -> None:
        row = _row("a")
        expected_fields = {
            "sample_id",
            "label",
            "graph_probability",
            "semantic_probability",
            "graph_prediction",
            "semantic_prediction",
            "graph_context_group",
            "semantic_truncated",
        }
        actual_fields = set(row.__dataclass_fields__.keys())
        assert expected_fields <= actual_fields
