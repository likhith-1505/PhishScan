from __future__ import annotations

from datetime import UTC, datetime

from ml.dataset.dedup import DedupUnit, deduplicate
from ml.dataset.normalize import normalize_sample
from ml.dataset.types import NormalizedSample, RawSample

_T1 = datetime(2024, 1, 1, tzinfo=UTC)
_T2 = datetime(2025, 1, 1, tzinfo=UTC)


def _sample(url: str, observed_at: datetime, source_id: str | None = None) -> NormalizedSample:
    return normalize_sample(
        RawSample(
            source="test",
            source_id=source_id,
            raw_url=url,
            raw_label="phishing",
            observed_at=observed_at,
            collected_at=_T1,
        )
    )


class TestCanonicalUrlDedup:
    def test_exact_repeat_is_removed(self) -> None:
        a = _sample("https://example.com/", _T1, source_id="1")
        b = _sample("https://example.com/", _T1, source_id="2")
        result = deduplicate([a, b], unit=DedupUnit.CANONICAL_URL)
        assert len(result.kept) == 1
        assert result.removed_count == 1

    def test_same_domain_different_times_is_not_removed(self) -> None:
        """A domain observed at two distinct times is two legitimate
        temporal samples — the whole point of this dedup unit."""
        a = _sample("https://example.com/", _T1, source_id="1")
        b = _sample("https://example.com/", _T2, source_id="2")
        result = deduplicate([a, b], unit=DedupUnit.CANONICAL_URL)
        assert len(result.kept) == 2
        assert result.removed_count == 0

    def test_first_observation_wins(self) -> None:
        a = _sample("https://example.com/", _T1, source_id="first")
        b = _sample("https://example.com/", _T1, source_id="second")
        result = deduplicate([a, b], unit=DedupUnit.CANONICAL_URL)
        assert result.kept[0].source_id == "first"


class TestDomainDedup:
    def test_collapses_multiple_temporal_observations(self) -> None:
        a = _sample("https://example.com/a", _T1, source_id="1")
        b = _sample("https://example.com/b", _T2, source_id="2")
        result = deduplicate([a, b], unit=DedupUnit.DOMAIN)
        assert len(result.kept) == 1


class TestExactUrlDedup:
    def test_trailing_slash_is_a_distinct_exact_url(self) -> None:
        a = _sample("https://example.com", _T1, source_id="1")
        b = _sample("https://example.com/", _T1, source_id="2")
        result = deduplicate([a, b], unit=DedupUnit.EXACT_URL)
        assert len(result.kept) == 2


class TestDedupResultReportsUnit:
    def test_result_carries_the_unit_used(self) -> None:
        result = deduplicate([], unit=DedupUnit.DOMAIN)
        assert result.unit is DedupUnit.DOMAIN
        assert result.kept == []
        assert result.removed_count == 0
