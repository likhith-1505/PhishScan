from __future__ import annotations

import ast
import inspect

from ml.dataset.labels import Label
from ml.semantic import url_groups as url_groups_module
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig
from ml.semantic.url_groups import UrlDiagnosticFlag, compute_flags, stratify_by_flag
from tests.ml.semantic.conftest import IDN_PUNYCODE_URL, LONG_URL, make_normalized_sample


class TestComputeFlags:
    def test_long_url_flag(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=1000))
        sample = make_normalized_sample(sample_id="long", url=LONG_URL)
        flags = compute_flags(sample, train_domains=frozenset(), tokenizer=tokenizer)
        assert flags[UrlDiagnosticFlag.LONG_URL] is True

    def test_short_url_is_not_long(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=1000))
        sample = make_normalized_sample(sample_id="short", url="https://a.example")
        flags = compute_flags(sample, train_domains=frozenset(), tokenizer=tokenizer)
        assert flags[UrlDiagnosticFlag.LONG_URL] is False

    def test_truncated_flag_reflects_tokenizer_truncation(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=16))
        sample = make_normalized_sample(sample_id="long", url=LONG_URL)
        flags = compute_flags(sample, train_domains=frozenset(), tokenizer=tokenizer)
        assert flags[UrlDiagnosticFlag.TRUNCATED] is True

    def test_idn_punycode_flag(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=1000))
        sample = make_normalized_sample(sample_id="idn", url=IDN_PUNYCODE_URL)
        flags = compute_flags(sample, train_domains=frozenset(), tokenizer=tokenizer)
        assert flags[UrlDiagnosticFlag.IDN_PUNYCODE] is True

    def test_non_idn_hostname_is_not_flagged(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=1000))
        sample = make_normalized_sample(sample_id="normal", url="https://example.com")
        flags = compute_flags(sample, train_domains=frozenset(), tokenizer=tokenizer)
        assert flags[UrlDiagnosticFlag.IDN_PUNYCODE] is False

    def test_unseen_target_domain_flag(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=1000))
        sample = make_normalized_sample(sample_id="s", url="https://never-seen.example")
        flags = compute_flags(sample, train_domains=frozenset({"seen.example"}), tokenizer=tokenizer)
        assert flags[UrlDiagnosticFlag.UNSEEN_TARGET_DOMAIN] is True

    def test_seen_target_domain_is_not_flagged(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=1000))
        sample = make_normalized_sample(sample_id="s", url="https://seen.example")
        flags = compute_flags(sample, train_domains=frozenset({"seen.example"}), tokenizer=tokenizer)
        assert flags[UrlDiagnosticFlag.UNSEEN_TARGET_DOMAIN] is False


class TestStratifyByFlag:
    def test_groups_are_independent_not_partitions(self) -> None:
        long_and_new = make_normalized_sample(sample_id="a", url=LONG_URL)
        train = [make_normalized_sample(sample_id="train-1", url="https://known.example")]

        groups = stratify_by_flag([long_and_new], train, max_sequence_length=1000)

        # A sample can appear in more than one group.
        assert long_and_new in groups[UrlDiagnosticFlag.LONG_URL]
        assert long_and_new in groups[UrlDiagnosticFlag.UNSEEN_TARGET_DOMAIN]

    def test_every_flag_key_is_present_even_if_empty(self) -> None:
        groups = stratify_by_flag([], [], max_sequence_length=256)
        assert set(groups.keys()) == set(UrlDiagnosticFlag)


class TestNeverUsesLabels:
    def test_flags_are_identical_regardless_of_label(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=1000))
        phishing_sample = make_normalized_sample(sample_id="p", url="https://a.example", label=Label.PHISHING)
        legitimate_sample = make_normalized_sample(sample_id="l", url="https://a.example", label=Label.LEGITIMATE)

        flags_phishing = compute_flags(phishing_sample, train_domains=frozenset(), tokenizer=tokenizer)
        flags_legitimate = compute_flags(legitimate_sample, train_domains=frozenset(), tokenizer=tokenizer)

        assert flags_phishing == flags_legitimate

    def test_module_source_never_reads_the_label_attribute(self) -> None:
        source = inspect.getsource(url_groups_module)
        tree = ast.parse(source)
        label_accesses = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "label"]
        assert label_accesses == []
