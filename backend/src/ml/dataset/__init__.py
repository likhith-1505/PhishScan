"""The temporal training dataset pipeline for `ml.graphsage`.

    Raw Dataset (adapters/)
        -> DatasetProvider.load()          -> RawSample
        -> normalize.normalize_sample()    -> NormalizedSample  (production URL normalization + canonical label)
        -> dedup.deduplicate()             -> NormalizedSample  (dedup, temporal observations preserved)
        -> TemporalSampleBuilder.build()   -> GraphSample        (graph_at_time() applied — see temporal.py)
        -> splits.chronological_split()    -> train / validation / test
        -> ml.graphsage training / evaluation

Architectural note: `ml/graphsage/` (the representation-learning core)
still never imports `providers/`, `services/enrichment/`, or
`services/investigation/` — that isolation is unchanged. This package,
`ml/dataset/`, is a different layer with a different job (turning real
phishing/legitimate URL datasets into graph samples) and is deliberately
allowed two narrow, documented exceptions: it reuses
`services.investigation.url_normalization.normalize_url` (a pure function,
no I/O) so training-time URL canonicalization can never drift from what a
live investigation does, and it reuses `services.graph.context.GraphContextCalculator`
(also pure) for cold-start stratification — the same precedent
`ml.graphsage.inference` already set. Neither exception pulls in a
provider, an enrichment call, or the orchestrator. See `normalize.py` and
`cold_start.py` for exactly where and why.

SUPPORTED SOURCES — and a real gap worth stating plainly
===========================================================
Three sources were named for this milestone: PhishTank, OpenPhish, and the
UCI Phishing Websites dataset (`adapters/phishtank.py`, `adapters/openphish.py`,
`adapters/uci_phishing.py`). Inspecting them turned up a genuine
methodological problem, not just an integration detail:

- PhishTank and OpenPhish are both **phishing-only** feeds — neither
  contains a single legitimate-URL example.
- The UCI dataset ships pre-extracted numeric features with no raw URL and
  no timestamp at all, so it's structurally incompatible with this
  pipeline (see `adapters/uci_phishing.py`'s docstring for the full
  explanation) — its adapter always raises rather than pretending to work.

Net result: **none of the three originally-named sources can supply a
legitimate-example half of the binary classification task.** A real
training run needs an additional, separately-sourced set of legitimate
URLs (e.g. a labeled Tranco/majestic-million subset) loaded through
`adapters/generic_csv.py`, this package's configurable CSV adapter. This is
documented here rather than worked around by fabricating legitimate
examples.

REAL DATASET STATUS
=====================
As of this milestone, this repository ships **no actual dataset files** —
no PhishTank export, no OpenPhish feed, no legitimate-URL CSV. Every
source is disabled by default (`config.py::DatasetPipelineConfig.empty()`)
and every adapter requires an explicit local path — nothing downloads
anything automatically. `tests/ml/dataset/` and the synthetic end-to-end
experiment (`tests/ml/dataset/test_end_to_end.py`) exercise the full
pipeline against small, checked-in, clearly-synthetic fixtures only.
**No performance number anywhere in this codebase should be read as a
result on real phishing data** — see `backend/README.md`'s "Temporal
GraphSAGE training" section for exactly what would need to be supplied to
run a real experiment.

HISTORICAL ENRICHMENT LIMITATION
===================================
Even with a real, timestamped URL dataset, this pipeline still cannot
honestly reconstruct *historical* DNS/RDAP/certificate-transparency state
for an arbitrary past date — this repository has no historical enrichment
archive, and today's live lookups only ever describe today. See
`graph_provider.py` and `services.graph.live_graph_provider` for exactly
how that limitation is represented (never hidden) in the pipeline.
"""

from __future__ import annotations
