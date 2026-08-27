"""`CharTokenizer` — a character-level tokenizer for normalized URLs.

WHY CHARACTER-LEVEL, NOT WORD/SUBWORD
========================================
URLs have no whitespace and are punctuation-dense (`.`, `/`, `-`, `_`, `?`,
`=`, `&`, `%`, `:`, ...) — ordinary natural-language word tokenization
assumes neither. A learned subword tokenizer (BPE/WordPiece/SentencePiece)
would need a training corpus and a training step of its own, introducing a
second thing to fit, version, and ship alongside the model — real
complexity for a project whose actual dataset situation (see
`ml/dataset/__init__.py`) is "no real dataset is configured yet". A
pretrained tokenizer (e.g. a BERT tokenizer) would pull in a large new
dependency and, per this milestone's spec, must never silently depend on
downloading anything at runtime.

Character-level tokenization needs none of that: the vocabulary is a fixed,
enumerable set of characters decided once, in code, with no fitting step
and no external asset. It's also exactly the property this milestone's
spec asks for directly — "must preserve meaningful structural tokens such
as . / - _ ? = & % :" — for free: at the character level, every one of
those *is* a token already, nothing is stripped, collapsed, or merged away.
This is also a well-established choice in the URL/phishing-classification
literature specifically (character-CNN/RNN URL classifiers), not a novel
guess for this project.

The tradeoff, stated plainly: character-level sequences are longer than
word/subword ones for the same text, which the Transformer's
`max_sequence_length` and attention cost both feel directly (see
`model.py`). That's an accepted, documented cost for a maintainable,
dependency-free, deterministic baseline — not free, but the "simplest
defensible approach" this milestone's spec explicitly asks for.

VOCABULARY
============
Three special tokens (`<pad>`, `<unk>`, `<cls>`, IDs 0/1/2) followed by a
fixed, deterministic character set: ASCII lowercase, ASCII uppercase,
digits, and the URL-relevant punctuation
`` :/?#[]@!$&'()*+,;=%-._~ `` (RFC 3986's reserved + unreserved character
classes) plus a literal space (URLs shouldn't contain one unencoded, but
tokenizing it rather than crashing or silently dropping it is the more
honest behaviour if one somehow appears). Any character outside this set
maps to `<unk>`, deterministically, never a crash.

In practice `<unk>` is reached from the **path or query** of a URL whose
`.canonical` still carries raw, non-ASCII bytes (`.../café` — `normalize_url`
keeps a path verbatim). It is *not* reached from the hostname: `normalize_url`
IDNA-encodes every non-ASCII hostname to its `xn--` A-label form (or rejects
it), so the hostname portion of `.canonical` is always ASCII by the time it
reaches this tokenizer — see `ml/semantic/__init__.py`'s "THE MODEL'S INPUT
STRING" note and `services/investigation/url_normalization._to_ascii_hostname`.

Order is fixed and never reordered without bumping `SemanticEncoderConfig`'s
checkpoint format version (see `model_store.py`) — reordering would silently
invalidate a saved embedding table's learned weights for every character
slot.
"""

from __future__ import annotations

import hashlib
import string
from dataclasses import dataclass

PAD_TOKEN = "<pad>"
UNK_TOKEN = "<unk>"
CLS_TOKEN = "<cls>"

PAD_ID = 0
UNK_ID = 1
CLS_ID = 2

_PUNCTUATION = """:/?#[]@!$&'()*+,;=%-._~"""
_CHARACTER_SET: tuple[str, ...] = tuple(string.ascii_lowercase + string.ascii_uppercase + string.digits + _PUNCTUATION + " ")

_CHAR_TO_ID: dict[str, int] = {char: index + 3 for index, char in enumerate(_CHARACTER_SET)}

VOCAB_SIZE = len(_CHAR_TO_ID) + 3  # + <pad>, <unk>, <cls>


def vocab_fingerprint() -> str:
    """A short, deterministic hash of the character set, in order — see
    `model_store.py`'s "VOCABULARY FINGERPRINT" note for why this exists:
    detecting a checkpoint trained against a since-reordered/resized
    vocabulary, which would otherwise silently load with every character's
    embedding row meaning something different than it did at training
    time."""
    return hashlib.sha256("".join(_CHARACTER_SET).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class CharTokenizerConfig:
    max_sequence_length: int = 256
    """Total sequence length budget *including* the leading `<cls>` token —
    see `model.py`'s "SEQUENCE LENGTH" note for why 256 and what it costs.
    Content beyond `max_sequence_length - 1` characters is truncated from
    the end, which — because the canonical URL string always starts with
    `scheme://hostname` (see `ml/semantic/__init__.py`) — means the
    hostname and the beginning of the path/query survive, and anything
    trailing (typically deep path segments or query tail) is dropped
    first, per this milestone's documented truncation policy.
    """


@dataclass(frozen=True)
class TokenizedUrl:
    token_ids: tuple[int, ...]
    """`<cls>` followed by up to `max_sequence_length - 1` character IDs —
    never padded here; padding is `input_builder.py`'s job, applied per
    batch, not per sample."""
    original_length: int
    """The un-truncated character count of the input string (not counting
    `<cls>`) — compare against `len(token_ids) - 1` to know how much was
    dropped, or just read `truncated` below."""
    truncated: bool


class CharTokenizer:
    def __init__(self, config: CharTokenizerConfig | None = None) -> None:
        self.config = config or CharTokenizerConfig()

    @property
    def vocab_size(self) -> int:
        return VOCAB_SIZE

    def encode(self, text: str) -> TokenizedUrl:
        """Deterministic and total — every `str` produces a `TokenizedUrl`,
        including the empty string (`token_ids == (CLS_ID,)`), never an
        exception. Reproducible from `text` and `self.config` alone: no
        hidden state, no fitting step, no randomness."""
        char_ids = [_CHAR_TO_ID.get(char, UNK_ID) for char in text]
        original_length = len(char_ids)

        content_budget = max(self.config.max_sequence_length - 1, 0)
        truncated = original_length > content_budget
        content = char_ids[:content_budget]

        return TokenizedUrl(token_ids=(CLS_ID, *content), original_length=original_length, truncated=truncated)
