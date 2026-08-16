"""A small, deliberately synthetic labeled URL dataset for the semantic
branch's end-to-end regression test — never real data (see
`ml/dataset/__init__.py`'s "REAL DATASET STATUS" note, which applies here
identically). Timestamps spread across several years so a genuine
chronological split (reused from `ml.dataset.splits`, see
`test_end_to_end.py`) has meaningful per-partition counts.
"""

from __future__ import annotations

from datetime import UTC, datetime

from ml.dataset.labels import Label
from ml.dataset.types import NormalizedSample
from tests.ml.semantic.conftest import make_normalized_sample

LONG_URL_TARGET_DOMAIN = "long-url-target.example"


def _month(year: int, month: int) -> datetime:
    return datetime(year, month, 1, tzinfo=UTC)


def build_synthetic_semantic_dataset() -> list[NormalizedSample]:
    """24 samples (12 phishing-looking, 12 legitimate-looking) with
    `observed_at` spread from 2020-01 to 2023-12, alternating label as time
    advances — the same shape `ml.dataset` fixtures use for the graph
    branch's own end-to-end test, so both branches' synthetic datasets are
    comparable in structure even though this one carries no graph at all.
    """
    samples: list[NormalizedSample] = []
    month_cursor = _month(2020, 1)

    for i in range(24):
        is_phishing = i % 2 == 0
        label = Label.PHISHING if is_phishing else Label.LEGITIMATE
        if is_phishing:
            url = f"https://secure-{i:02d}.verify-account.example/login/confirm?session=deadbeef{i}"
        else:
            url = f"https://shop-{i:02d}.example.com/products/item-{i}"

        reference_time = month_cursor
        next_month = month_cursor.month + 2
        next_year = month_cursor.year + (next_month - 1) // 12
        month_cursor = _month(next_year, ((next_month - 1) % 12) + 1)

        samples.append(
            make_normalized_sample(sample_id=f"synthetic-{i}", url=url, label=label, reference_time=reference_time)
        )

    # One deliberately long URL sample, near the end of the timeline —
    # exercises truncation-rate reporting in the full pipeline.
    long_url = f"https://{LONG_URL_TARGET_DOMAIN}/" + "path-segment-" * 40
    samples.append(
        make_normalized_sample(
            sample_id="synthetic-long-url",
            url=long_url,
            label=Label.PHISHING,
            reference_time=_month(2023, 11),
        )
    )

    return samples
