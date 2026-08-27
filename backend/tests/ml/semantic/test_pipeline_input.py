"""What actually reaches the tokenizer once a raw URL has been through the
production `normalize_url` (audit sections 31-33): the *pipeline* input, not
the tokenizer tested in isolation on hand-written strings.

Key facts these tests pin, because the module docstrings previously
mis-stated them:

- `normalize_url` IDNA-encodes every non-ASCII hostname to its `xn--`
  A-label form (or rejects it). The hostname portion of `.canonical` is
  therefore always ASCII by the time the tokenizer sees it — a raw Unicode
  hostname never reaches the tokenizer as `<unk>` soup.
- `<unk>` is still reachable, but from raw non-ASCII bytes left in a
  *path/query* (`normalize_url` keeps a path verbatim).
- Control characters and whitespace in a hostname are rejected by
  `normalize_url`, not silently mapped to `<unk>` by the tokenizer. The
  Transformer is never the sanitation layer.
"""

from __future__ import annotations

import pytest

from domain.errors import InvalidUrlError
from ml.semantic.tokenizer import UNK_ID, CharTokenizer, CharTokenizerConfig
from services.investigation.url_normalization import normalize_url

_TOKENIZER = CharTokenizer(CharTokenizerConfig(max_sequence_length=512))


def _tokens_of(raw_url: str) -> tuple[int, ...]:
    return _TOKENIZER.encode(normalize_url(raw_url).canonical).token_ids


class TestIdnHostnamesReachTheTokenizerAsAscii:
    @pytest.mark.parametrize(
        "raw_url",
        [
            "https://münchen.de/login",
            "https://райффейзен.example/konto",
            "https://例子.测试/path",
            "https://ЕХАМРLЕ.com/",  # Cyrillic homograph of EXAMPLE
        ],
    )
    def test_unicode_hostname_is_punycoded_before_tokenization_no_unk(self, raw_url: str) -> None:
        normalized = normalize_url(raw_url)
        assert normalized.hostname.isascii()
        assert "xn--" in normalized.hostname
        # The hostname contributes no <unk>. (A path could, but these have
        # plain ASCII paths.)
        assert UNK_ID not in _tokens_of(raw_url)

    def test_unicode_and_punycode_spellings_of_one_domain_tokenize_identically(self) -> None:
        assert _tokens_of("https://münchen.de/x") == _tokens_of("https://xn--mnchen-3ya.de/x")


class TestUnkStillComesFromPathBytes:
    def test_raw_unicode_in_the_path_produces_unk(self) -> None:
        assert UNK_ID in _tokens_of("https://example.com/café")

    def test_ascii_path_produces_no_unk(self) -> None:
        assert UNK_ID not in _tokens_of("https://example.com/a/b-c_d?e=f&g=h")


class TestNormalizeUrlIsTheSanitationLayer:
    @pytest.mark.parametrize(
        "raw_url",
        [
            "https://exa%00mple.com/",  # NUL in hostname (percent-encoded)
            "https://exa%0d%0ample.com/",  # CRLF in hostname
            "https://exa mple.com/",  # raw space in hostname
        ],
    )
    def test_control_and_whitespace_hostnames_are_rejected_before_the_tokenizer(self, raw_url: str) -> None:
        with pytest.raises(InvalidUrlError):
            normalize_url(raw_url)

    def test_percent_encoded_control_bytes_in_a_path_stay_printable(self) -> None:
        # `%00` in a path is kept verbatim as three printable ASCII
        # characters — the tokenizer never sees a real NUL byte.
        canonical = normalize_url("https://example.com/a%00b").canonical
        assert "%00" in canonical
        assert all(0x20 <= ord(ch) < 0x7F for ch in canonical)
        assert UNK_ID not in _TOKENIZER.encode(canonical).token_ids
