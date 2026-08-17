"""The graph-only vs. semantic-only comparison experiment.

Answers one question this milestone exists to serve — not "which modality
is better" in the abstract, but:

> On exactly the same samples, under exactly the same split and threshold
> policy, how does each independently-trained branch actually perform, and
> do their errors overlap or complement each other?

This is explicitly **not** a fusion milestone — see section 23 of the spec
that introduced this package. Nothing here concatenates, weights, gates, or
otherwise combines the two branches' outputs into a single verdict. It
trains `GraphOnlyModel` and `SemanticOnlyModel` independently (each via its
own existing trainer), evaluates each under a controlled protocol, and
produces the descriptive evidence — coverage, per-group metrics,
disagreement, correlation — that a *future* fusion milestone would need to
justify its design. That future milestone doesn't exist yet.

PIPELINE
==========

    list[NormalizedSample]                        (ml.dataset — shared identity for both branches)
        -> ml.dataset.splits.chronological_split   (shared, generic — one split, not two)
        -> ml.experiments.alignment.align_samples  (per-sample: could the graph branch build a graph for this one?)
        -> ml.graphsage.supervised_training.GraphOnlyTrainer     (independent)
        -> ml.semantic.training.SemanticOnlyTrainer              (independent)
        -> ml.graphsage.threshold.select_threshold (same policy, applied separately per branch's own validation subset)
        -> ml.experiments.coverage / manifest / disagreement / stats
        -> ComparisonExperimentResult -> ml.experiments.artifacts

ARCHITECTURAL NOTE
=====================
This package is the one place allowed to depend on **both**
`ml.graphsage` and `ml.semantic` — neither of those two packages ever
depends on the other or on this one (see their own `__init__.py` files for
that isolation). `ml/experiments/` sits above both, the same way
`ml/dataset/experiment.py` sits above `ml.graphsage` alone.

NO LABELS AS MODEL FEATURES
==============================
Every label in this package's data structures (`ManifestEntry.label`,
`PredictionRow.label`) exists for reporting/provenance — computing metrics,
building the manifest, writing the prediction artifact — never as an input
to either model. Both `GraphOnlyModel` and `SemanticOnlyModel` already
enforce this at the encoder level (see their own leakage tests); this
package doesn't relax that anywhere.

REAL DATA STATUS
===================
Identical situation to both branches individually (see
`ml/dataset/__init__.py` and `ml/semantic/__init__.py`): this repository
ships no real phishing/legitimate URL dataset. Every test here, including
the full synthetic end-to-end comparison, runs against a small, checked-in,
clearly-synthetic fixture. **No metric produced by this package is a
real-world result, and nothing here claims one modality outperforms the
other.**
"""

from __future__ import annotations
