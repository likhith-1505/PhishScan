"""The independent URL-semantic Transformer branch.

Answers one research question, separate from the graph branch's own (see
`ml/dataset/__init__.py`):

> How much predictive signal is present in the URL string itself?

Architectural boundary — read literally, not loosely:

    raw URL string
        -> services.investigation.url_normalization.normalize_url  (reused, not reimplemented)
        -> NormalizedUrl.canonical                                  (the deterministic input string — see below)
        -> ml.semantic.tokenizer.CharTokenizer
        -> ml.semantic.input.SemanticInputBuilder
        -> ml.semantic.model.SemanticUrlEncoder
        -> url_embedding
        -> ml.semantic.classifier.SemanticOnlyClassifier
        -> semantic_logit / semantic_probability

This package never imports `ml.graphsage`, `providers/`, `services/enrichment/`,
or `services/investigation/orchestrator.py`. It has no idea DNS, RDAP,
crt.sh, ASN, an infrastructure graph, or GraphSAGE exist — the model never
receives an IP, ASN, certificate, registrar, nameserver, graph context, or
neighbour count of any kind, by construction (there is no code path here
that could reach one). The one deliberate, narrow exception, matching the
precedent `ml/dataset/` already set: `services.investigation.url_normalization.normalize_url`
is reused directly (a pure, side-effect-free string function, no I/O)
rather than reimplemented — this milestone's spec requires it explicitly.
A second, spec-mandated exception is evaluation infrastructure, not the
model itself: `ml.graphsage.metrics` and `ml.graphsage.threshold` are
reused by `ml/semantic/experiment.py` because they're generic
probability/label utilities with no graph-specific logic — see that
module's docstring.

THE MODEL'S INPUT STRING
===========================
Exactly `NormalizedUrl.canonical` (`services/investigation/url_normalization.py`)
— the same string a live investigation already computes, not a second
serialization invented for this branch. Concretely, for
`scheme://hostname[:port]path[?query]`:

  scheme    lowercased, always present (`http`/`https` only — see
            `normalize_url`'s own validation)
  hostname  lowercased, trailing root dot stripped, and IDNA-encoded to its
            ASCII `xn--` (punycode) A-label form by `normalize_url` itself
            (`_to_ascii_hostname`) — a non-ASCII IDN hostname is therefore
            either already `xn--…` ASCII by the time it reaches the
            tokenizer, or was rejected upstream as an invalid hostname. The
            tokenizer's `<unk>` handling still matters, but for raw non-ASCII
            bytes left in a *path/query* (which `normalize_url` keeps
            verbatim), not for the hostname.
  port      included as `:<port>` only when the URL specified a non-default
            port explicitly
  path      preserved verbatim, including case — `normalize_url` does not
            lowercase it
  query     preserved verbatim when present, prefixed with `?`
  fragment  **always dropped** — fragments are never sent to a server, so
            `normalize_url` never includes one in `.canonical` at all; this
            branch inherits that omission rather than making its own
            separate decision about it

No information is silently added or altered beyond what `normalize_url`
itself already does for the live investigation pipeline; see that module
for the exact validation and normalization rules.

TOKENIZATION, ARCHITECTURE, SEQUENCE LENGTH
==============================================
See `tokenizer.py` (why character-level, the fixed vocabulary) and
`model.py` (the Transformer encoder, its configuration, and the
truncation policy) for the full, documented rationale.

SCOPE — WHAT THIS MILESTONE DOES NOT DO
===========================================
No fusion gate. No combination with the GraphSAGE embedding or any
infrastructure signal. No hybrid classifier. Not wired into the public
investigation API — `services/detection/` still uses its existing
mock/interface abstraction untouched. `SemanticOnlyModel` exists purely to
measure the semantic branch's own signal, exactly as `GraphOnlyModel`
exists purely to measure the graph branch's — see `ml/dataset/__init__.py`'s
"REAL DATASET STATUS" note, which applies here identically: this repository
ships no real phishing/legitimate URL dataset, so no performance number
produced by this package is a real-world result.
"""

from __future__ import annotations
