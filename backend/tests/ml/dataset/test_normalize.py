from __future__ import annotations

from datetime import UTC, datetime

import pytest

from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.labels import Label
from ml.dataset.normalize import normalize_sample, normalize_samples, normalize_url
from ml.dataset.types import RawSample, TemporalConfidence
from services.investigation.url_normalization import normalize_url as production_normalize_url

_COLLECTED = datetime(2026, 1, 1, tzinfo=UTC)
_OBSERVED = datetime(2025, 6, 15, tzinfo=UTC)


def _raw(**overrides: object) -> RawSample:
    defaults: dict[str, object] = dict(
        source="phishtank",
        source_id="123",
        raw_url="https://Example.COM/path",
        raw_label="phishing",
        observed_at=_OBSERVED,
        collected_at=_COLLECTED,
    )
    defaults.update(overrides)
    return RawSample(**defaults)  # type: ignore[arg-type]


class TestReusesProductionNormalization:
    def test_normalize_url_is_the_same_function_as_the_production_module(self) -> None:
        """The whole point of this module — see its docstring. If this ever
        breaks, someone introduced a second normalization implementation."""
        assert normalize_url is production_normalize_url

    def test_target_domain_matches_production_hostname_normalization(self) -> None:
        sample = normalize_sample(_raw(raw_url="https://EXAMPLE.com./page"))
        assert sample.target_domain == "example.com"
        assert sample.normalized_url.hostname == "example.com"


class TestReferenceTimeConfidence:
    def test_observed_at_present_gives_source_timestamp_confidence(self) -> None:
        sample = normalize_sample(_raw(observed_at=_OBSERVED))
        assert sample.reference_time_confidence is TemporalConfidence.SOURCE_TIMESTAMP
        assert sample.reference_time == _OBSERVED

    def test_observed_at_absent_falls_back_to_collection_time(self) -> None:
        sample = normalize_sample(_raw(observed_at=None))
        assert sample.reference_time_confidence is TemporalConfidence.COLLECTION_TIME
        assert sample.reference_time == _COLLECTED

    def test_never_uses_todays_time_when_observed_at_is_known(self) -> None:
        """Section 7's core requirement: a historical observation must not
        be reference-timed as if it happened now."""
        sample = normalize_sample(_raw(observed_at=_OBSERVED))
        assert sample.reference_time != _COLLECTED


class TestLabelNormalization:
    def test_normalizes_a_source_specific_label(self) -> None:
        sample = normalize_sample(_raw(raw_label="phish"))
        assert sample.label is Label.PHISHING

    def test_invalid_url_raises_unparseable_record(self) -> None:
        with pytest.raises(DatasetError) as excinfo:
            normalize_sample(_raw(raw_url="not a url"))
        assert excinfo.value.code is DatasetErrorCode.UNPARSEABLE_RECORD

    def test_unrecognized_label_raises_unparseable_record(self) -> None:
        with pytest.raises(DatasetError) as excinfo:
            normalize_sample(_raw(raw_label="maybe"))
        assert excinfo.value.code is DatasetErrorCode.UNPARSEABLE_RECORD


class TestSampleId:
    def test_deterministic_across_repeated_calls(self) -> None:
        a = normalize_sample(_raw())
        b = normalize_sample(_raw())
        assert a.sample_id == b.sample_id

    def test_distinct_source_ids_produce_distinct_sample_ids(self) -> None:
        a = normalize_sample(_raw(source_id="1"))
        b = normalize_sample(_raw(source_id="2"))
        assert a.sample_id != b.sample_id

    def test_same_url_different_observed_at_gets_distinct_sample_id_when_no_source_id(self) -> None:
        """A domain observed at two different times is two distinct
        samples, not a collision — see dedup.py for why that matters."""
        a = normalize_sample(_raw(source_id=None, observed_at=_OBSERVED))
        b = normalize_sample(_raw(source_id=None, observed_at=datetime(2020, 1, 1, tzinfo=UTC)))
        assert a.sample_id != b.sample_id


class TestNormalizeSamplesBatch:
    def test_collects_per_record_errors_instead_of_aborting(self) -> None:
        raws = [_raw(source_id="1"), _raw(source_id="2", raw_url="not a url"), _raw(source_id="3")]
        normalized, errors = normalize_samples(raws)
        assert len(normalized) == 2
        assert len(errors) == 1
        assert errors[0].code is DatasetErrorCode.UNPARSEABLE_RECORD
