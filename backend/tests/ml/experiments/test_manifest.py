from __future__ import annotations

from ml.dataset.cold_start import ColdStartGroup
from ml.dataset.graph_provider import SyntheticGraphProvider
from ml.experiments.alignment import align_samples
from ml.experiments.manifest import build_manifest
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig
from tests.ml.experiments.conftest import graph_with_n_ips, make_normalized_sample, utc


class TestBuildManifest:
    def test_entry_reflects_graph_availability(self) -> None:
        samples = [
            make_normalized_sample(sample_id="a", url="https://a.example", reference_time=utc(2020, 1, 1)),
            make_normalized_sample(sample_id="b", url="https://b.example", reference_time=utc(2020, 1, 1)),
        ]
        provider = SyntheticGraphProvider(graphs={"a.example": graph_with_n_ips("a.example", 3, first_seen=utc(2020, 1, 1))})
        alignment = align_samples(samples, provider)
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=256))

        entries = build_manifest(["a", "b"], alignment, tokenizer=tokenizer)
        by_id = {e.sample_id: e for e in entries}

        assert by_id["a"].graph_available is True
        assert by_id["a"].graph_context_group is not None
        assert by_id["b"].graph_available is False
        assert by_id["b"].graph_context_group is None
        assert by_id["b"].semantic_available is True

    def test_url_length_and_truncation_are_computed_from_actual_tokenization(self) -> None:
        long_url = "https://a.example/" + "x" * 500
        samples = [make_normalized_sample(sample_id="a", url=long_url, reference_time=utc(2020, 1, 1))]
        alignment = align_samples(samples, SyntheticGraphProvider(graphs={}))
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=32))

        entries = build_manifest(["a"], alignment, tokenizer=tokenizer)

        assert entries[0].url_length == len(long_url)
        assert entries[0].semantic_truncated is True

    def test_short_url_is_not_truncated(self) -> None:
        samples = [make_normalized_sample(sample_id="a", url="https://a.example", reference_time=utc(2020, 1, 1))]
        alignment = align_samples(samples, SyntheticGraphProvider(graphs={}))
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=256))

        entries = build_manifest(["a"], alignment, tokenizer=tokenizer)
        assert entries[0].semantic_truncated is False

    def test_missing_sample_id_is_skipped_not_a_crash(self) -> None:
        alignment = align_samples([], SyntheticGraphProvider(graphs={}))
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=256))
        entries = build_manifest(["does-not-exist"], alignment, tokenizer=tokenizer)
        assert entries == []

    def test_cold_start_group_is_a_valid_enum_member(self) -> None:
        samples = [make_normalized_sample(sample_id="a", url="https://a.example", reference_time=utc(2020, 1, 1))]
        provider = SyntheticGraphProvider(graphs={"a.example": graph_with_n_ips("a.example", 0, first_seen=utc(2020, 1, 1))})
        alignment = align_samples(samples, provider)
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=256))

        entries = build_manifest(["a"], alignment, tokenizer=tokenizer)
        assert entries[0].graph_context_group is ColdStartGroup.ZERO
