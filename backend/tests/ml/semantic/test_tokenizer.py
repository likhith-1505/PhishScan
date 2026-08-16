from __future__ import annotations

from ml.semantic.tokenizer import (
    CLS_ID,
    PAD_ID,
    UNK_ID,
    CharTokenizer,
    CharTokenizerConfig,
    vocab_fingerprint,
)
from tests.ml.semantic.conftest import IDN_PUNYCODE_URL, LONG_URL, RAW_UNICODE_URL


class TestDeterminism:
    def test_same_input_produces_identical_token_ids(self) -> None:
        tokenizer = CharTokenizer()
        a = tokenizer.encode("https://example.com/login")
        b = tokenizer.encode("https://example.com/login")
        assert a.token_ids == b.token_ids

    def test_different_tokenizer_instances_agree(self) -> None:
        """No fitting step, no hidden state — two independently constructed
        tokenizers must produce the same encoding for the same input."""
        a = CharTokenizer().encode("https://example.com/a?b=c")
        b = CharTokenizer().encode("https://example.com/a?b=c")
        assert a.token_ids == b.token_ids

    def test_vocab_fingerprint_is_deterministic_and_stable(self) -> None:
        assert vocab_fingerprint() == vocab_fingerprint()
        assert isinstance(vocab_fingerprint(), str)
        assert len(vocab_fingerprint()) > 0


class TestClsToken:
    def test_every_encoding_starts_with_cls(self) -> None:
        tokenizer = CharTokenizer()
        assert tokenizer.encode("https://example.com").token_ids[0] == CLS_ID

    def test_empty_string_still_produces_just_cls(self) -> None:
        tokenizer = CharTokenizer()
        result = tokenizer.encode("")
        assert result.token_ids == (CLS_ID,)
        assert result.original_length == 0
        assert result.truncated is False


class TestPunctuationPreservation:
    def test_structural_punctuation_survives_as_distinct_tokens(self) -> None:
        """`. / - _ ? = & % :` must never be stripped — at the character
        level each is trivially its own token, which this asserts
        end-to-end rather than assuming."""
        tokenizer = CharTokenizer()
        text = "a.b/c-d_e?f=g&h%i:j"
        result = tokenizer.encode(text)
        # CLS + one token per character, none collapsed or dropped.
        assert len(result.token_ids) == 1 + len(text)

    def test_unknown_character_maps_to_unk_not_a_crash(self) -> None:
        tokenizer = CharTokenizer()
        result = tokenizer.encode(RAW_UNICODE_URL)
        assert UNK_ID in result.token_ids

    def test_punycode_hostname_is_fully_ascii_and_tokenizes_without_unk(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=200))
        result = tokenizer.encode(IDN_PUNYCODE_URL)
        assert UNK_ID not in result.token_ids


class TestTruncation:
    def test_short_url_is_not_truncated(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=64))
        result = tokenizer.encode("https://example.com/")
        assert result.truncated is False

    def test_url_exceeding_max_length_is_truncated_deterministically(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=32))
        result = tokenizer.encode(LONG_URL)
        assert result.truncated is True
        assert len(result.token_ids) == 32  # <cls> + 31 characters, the full budget

    def test_truncation_preserves_scheme_and_hostname_prefix(self) -> None:
        """Truncating from the end (not the middle, not randomly) means the
        truncated encoding's content is exactly the original string's
        prefix — verified by comparing against directly encoding that same
        prefix with room to spare, not just asserting a length."""
        full_text = "https://example.com/some/very/long/path"
        budget = 20  # <cls> + 19 characters
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=budget))
        truncated_result = tokenizer.encode(full_text)

        expected_prefix = full_text[: budget - 1]
        prefix_tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=1000))
        prefix_result = prefix_tokenizer.encode(expected_prefix)

        assert truncated_result.truncated is True
        assert truncated_result.token_ids == prefix_result.token_ids
        assert expected_prefix.startswith("https://example.com")

    def test_url_at_exactly_max_length_is_not_truncated(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=10))
        text = "a" * 9  # exactly fills the content budget (max_sequence_length - 1)
        result = tokenizer.encode(text)
        assert result.truncated is False
        assert len(result.token_ids) == 10

    def test_url_one_character_over_max_length_is_truncated(self) -> None:
        tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=10))
        text = "a" * 10  # one more than the content budget
        result = tokenizer.encode(text)
        assert result.truncated is True
        assert len(result.token_ids) == 10


class TestVocabSize:
    def test_vocab_size_accounts_for_special_tokens(self) -> None:
        tokenizer = CharTokenizer()
        assert tokenizer.vocab_size > 3  # more than just pad/unk/cls
        assert PAD_ID == 0
        assert UNK_ID == 1
        assert CLS_ID == 2
