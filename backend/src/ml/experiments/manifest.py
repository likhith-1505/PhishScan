"""`build_manifest` — one row per sample describing exactly what each
modality had to work with, independent of any model output. This is the
spec's "comparison dataset manifest": `sample_id`, `target_domain`,
`reference_time`, `label`, `graph_available`, `semantic_available`,
`graph_context_group`, `url_length`, `semantic_truncated`.

Deliberately built *before* any model runs — nothing here depends on a
prediction, so the same manifest describes the comparison regardless of
which models end up trained on it. `label` is included for provenance and
manifest completeness only, exactly as it already exists on every sample —
see `ml/experiments/__init__.py`'s "no labels as model features" note: a
manifest row is not a feature vector.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from ml.dataset.cold_start import ColdStartGroup, ColdStartThresholds, classify, neighbour_count_of
from ml.dataset.labels import Label
from ml.experiments.alignment import AlignmentResult
from ml.semantic.tokenizer import CharTokenizer


@dataclass(frozen=True)
class ManifestEntry:
    sample_id: str
    target_domain: str
    reference_time: datetime
    label: Label
    graph_available: bool
    semantic_available: bool
    graph_context_group: ColdStartGroup | None
    """`None` when `graph_available` is `False` — there is no graph to
    compute a neighbour count from."""
    url_length: int
    semantic_truncated: bool


_DEFAULT_COLD_START_THRESHOLDS = ColdStartThresholds()


def build_manifest(
    sample_ids: list[str],
    alignment: AlignmentResult,
    *,
    tokenizer: CharTokenizer,
    cold_start_thresholds: ColdStartThresholds = _DEFAULT_COLD_START_THRESHOLDS,
) -> list[ManifestEntry]:
    entries: list[ManifestEntry] = []
    for sample_id in sample_ids:
        normalized = alignment.normalized_samples_by_id.get(sample_id)
        if normalized is None:
            continue

        graph_sample = alignment.graph_samples_by_id.get(sample_id)
        graph_available = graph_sample is not None
        graph_context_group = classify(neighbour_count_of(graph_sample), cold_start_thresholds) if graph_sample else None

        tokenized = tokenizer.encode(normalized.normalized_url.canonical)

        entries.append(
            ManifestEntry(
                sample_id=sample_id,
                target_domain=normalized.target_domain,
                reference_time=normalized.reference_time,
                label=normalized.label,
                graph_available=graph_available,
                semantic_available=sample_id in alignment.semantic_available_ids,
                graph_context_group=graph_context_group,
                url_length=len(normalized.normalized_url.canonical),
                semantic_truncated=tokenized.truncated,
            )
        )
    return entries
