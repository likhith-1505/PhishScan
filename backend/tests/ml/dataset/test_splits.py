from __future__ import annotations

import pytest

from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.labels import Label
from ml.dataset.splits import (
    TemporalSplitConfig,
    chronological_split,
    derive_boundaries_from_distribution,
)
from ml.dataset.types import TemporalConfidence
from tests.ml.dataset.conftest import make_graph_sample, utc


class TestChronologicalSplit:
    def test_partitions_samples_by_reference_time(self) -> None:
        samples = [
            make_graph_sample(sample_id="a", reference_time=utc(2020, 1, 1)),
            make_graph_sample(sample_id="b", reference_time=utc(2021, 6, 1)),
            make_graph_sample(sample_id="c", reference_time=utc(2022, 12, 1)),
        ]
        config = TemporalSplitConfig(train_end=utc(2021, 1, 1), validation_end=utc(2022, 1, 1))

        assignment = chronological_split(samples, config)

        assert [s.sample_id for s in assignment.train] == ["a"]
        assert [s.sample_id for s in assignment.validation] == ["b"]
        assert [s.sample_id for s in assignment.test] == ["c"]

    def test_boundaries_are_half_open_no_sample_in_two_partitions(self) -> None:
        boundary_sample = make_graph_sample(sample_id="on-boundary", reference_time=utc(2021, 1, 1))
        config = TemporalSplitConfig(train_end=utc(2021, 1, 1), validation_end=utc(2022, 1, 1))

        assignment = chronological_split([boundary_sample], config)

        assert [s.sample_id for s in assignment.train] == ["on-boundary"]
        assert assignment.validation == []
        assert assignment.test == []

    def test_invalid_boundary_order_raises(self) -> None:
        with pytest.raises(DatasetError) as excinfo:
            TemporalSplitConfig(train_end=utc(2022, 1, 1), validation_end=utc(2021, 1, 1))
        assert excinfo.value.code is DatasetErrorCode.INVALID_SPLIT_BOUNDARY

    def test_collection_time_samples_excluded_by_default(self) -> None:
        low_confidence = make_graph_sample(
            sample_id="low-confidence", reference_time=utc(2020, 6, 1), reference_time_confidence=TemporalConfidence.COLLECTION_TIME
        )
        source_timestamped = make_graph_sample(sample_id="ok", reference_time=utc(2020, 6, 1))
        config = TemporalSplitConfig(train_end=utc(2021, 1, 1), validation_end=utc(2022, 1, 1))

        assignment = chronological_split([low_confidence, source_timestamped], config)

        assert [s.sample_id for s in assignment.train] == ["ok"]
        assert assignment.summary.excluded_low_confidence_count == 1

    def test_include_collection_time_samples_opt_in(self) -> None:
        low_confidence = make_graph_sample(
            sample_id="low-confidence", reference_time=utc(2020, 6, 1), reference_time_confidence=TemporalConfidence.COLLECTION_TIME
        )
        config = TemporalSplitConfig(
            train_end=utc(2021, 1, 1), validation_end=utc(2022, 1, 1), include_collection_time_samples=True
        )

        assignment = chronological_split([low_confidence], config)

        assert [s.sample_id for s in assignment.train] == ["low-confidence"]
        assert assignment.summary.excluded_low_confidence_count == 0

    def test_summary_reports_label_counts_per_partition(self) -> None:
        samples = [
            make_graph_sample(sample_id="a", reference_time=utc(2020, 1, 1), label=Label.PHISHING),
            make_graph_sample(sample_id="b", reference_time=utc(2020, 2, 1), label=Label.LEGITIMATE),
        ]
        config = TemporalSplitConfig(train_end=utc(2021, 1, 1), validation_end=utc(2022, 1, 1))

        assignment = chronological_split(samples, config)

        assert assignment.summary.train.count == 2
        assert assignment.summary.train.phishing_count == 1
        assert assignment.summary.train.legitimate_count == 1


class TestDeriveBoundariesFromDistribution:
    def test_derives_boundaries_from_actual_time_coverage(self) -> None:
        samples = [make_graph_sample(sample_id=str(i), reference_time=utc(2020 + i, 1, 1)) for i in range(10)]

        config = derive_boundaries_from_distribution(samples, train_fraction=0.7, validation_fraction=0.15)

        assignment = chronological_split(samples, config)
        assert len(assignment.train) + len(assignment.validation) + len(assignment.test) == 10
        assert len(assignment.test) >= 1

    def test_too_few_samples_raises(self) -> None:
        samples = [make_graph_sample(sample_id="a", reference_time=utc(2020, 1, 1))]
        with pytest.raises(DatasetError) as excinfo:
            derive_boundaries_from_distribution(samples)
        assert excinfo.value.code is DatasetErrorCode.NO_SAMPLES

    def test_invalid_fractions_raise(self) -> None:
        samples = [make_graph_sample(sample_id=str(i), reference_time=utc(2020 + i, 1, 1)) for i in range(5)]
        with pytest.raises(DatasetError) as excinfo:
            derive_boundaries_from_distribution(samples, train_fraction=0.9, validation_fraction=0.5)
        assert excinfo.value.code is DatasetErrorCode.INVALID_SPLIT_BOUNDARY
