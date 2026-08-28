# PhishScan — research-baseline-v1

This document and `research-baseline-v1.json` freeze the repository as the
reference point for the **first real dataset experiment**. Exact values
(configs, fingerprints, dependency versions) live in the JSON manifest; this
file is the human-readable methodology and the freeze rule.

`research-baseline-v1` = exact code + exact research methodology + exact model
configuration + exact artifact contract. Every future dataset experiment must
be reproducible from this baseline.

---

## 1. Frozen research contracts

These semantics are **frozen**. Changing any of them requires a new baseline
version (see §7). Each is enforced by the named tests.

| Contract | Frozen behaviour | Locked by |
| --- | --- | --- |
| **URL normalization** | Host lowercased, FQDN root dot stripped, IDN → punycode. One canonicalization shared by the DNS query, RDAP path, CT query and graph identity — they can never disagree about "which host". | `domain/investigation/url.py`, `services/investigation/url_normalization.py`; `test_url_identity.py`, `test_url_normalization*.py` |
| **Provider status semantics** | `ProviderStatus {ok, empty, failed, simulated}`; error codes are a stable `StrEnum`. `failed`/`unavailable` ≠ `empty`/`no_data` ≠ `not_applicable`/`unsupported` — never collapsed. CT `ct_unavailable` ≠ CT `no_data`; RDAP `rdap_tld_not_supported` ≠ domain unregistered; ASN failed ≠ no ASN. | `domain/investigation/diagnostics.py`, `providers/errors.py`; `test_ct_failover.py`, `test_boundary_invariants.py`, `test_live_observation_provenance.py` |
| **Canonical evidence** | `InvestigationResult` JSON is the durable schema. A report embeds the investigation's own graph; comparison diffs by canonical id. | `test_boundary_end_to_end.py`, `test_boundary_invariants.py`, `test_evidence_traceability.py` |
| **Graph node / edge identity** | `domain:<canonical>`, `ip:<canonical>`, `asn:<canonical>`, `nameserver:<canonical>`, `registrar:<canonical>`, `certificate:ctid-<sha256 fingerprint>` (or `serial-<hash>` fallback), edges `edge_<sha256(source\|type\|target)[:16]>`. Content-derived, stable across investigations of the same infrastructure, order-independent. | `domain/infrastructure/identity.py`, `services/graph/builder.py`; `test_graph_builder.py`, `test_url_identity.py` |
| **Graph provenance** | Every node/edge carries `EvidenceProvenance{source, status, provider, observed_at}`, derived from `EnrichmentSource.provider` (never config). `status ∈ {observed, historical, simulated, derived, unavailable}`. CT evidence is `historical`; a live-TLS certificate never masquerades as CT and vice versa; the answering CT service's identity survives to the report. | `domain/infrastructure/provenance.py`, `services/graph/builder.py`; `test_graph_provenance.py`, `test_ct_failover_provenance.py`, `test_enrichment_provenance.py` |
| **Timestamp semantics** | All datetimes tz-aware UTC with offset; round-trip lossless to microseconds through SQLite/API. Provider-observed `first_seen`/`observed_at` are never replaced with the load or build time. A CT `entry_timestamp` at/after retrieval time is discarded conservatively (falls back to retrieval time). | `services/graph/builder.py`; `test_boundary_invariants.py`, `test_graph_temporal_integrity.py`, `test_live_observation_provenance.py` |
| **`graph_at_time()`** | `graph_at_time(graph, reference_time)` keeps a node/edge only if `first_seen is not None` **and** `first_seen <= reference_time`; an edge additionally needs both endpoints visible. The single point where a full graph is cut down to what was knowable at `reference_time`. | `ml/dataset/temporal.py`; `test_temporal.py`, `test_unknown_timestamp_leakage.py`, `test_temporal_leakage.py` |
| **Unknown timestamp handling** | `first_seen is None` → excluded from every historical reconstruction, **never backfilled**. Retained only in the unfiltered graph. An undated edge on a dated node is dropped; an undated node drops itself and its edges. | `ml/dataset/temporal.py`; `test_unknown_timestamp_leakage.py` |
| **Semantic baseline** | `LexicalSemanticDetector` — deterministic lexical rules (brand lookalike, low-cost TLD, hostname structure). Not a trained model; feeds the `semantic_score` only. | `services/detection/semantic.py`, `services/detection/heuristics.py`; `test_semantic_detector.py`, `test_detection_false_positives.py` |
| **Fusion** | `WeightedFusion` — deterministic weighted mean of modality scores. `classification = LEGITIMATE` for `score < 35` (the SUSPICIOUS threshold). No validated fused detector is deployed: `model_status` is always `EXPERIMENTAL`. | `services/detection/fusion.py`; `test_credibility_language.py`, `test_assessment*.py` |
| **Graph availability / context** | `GraphEvaluationState {evaluated, no_observed_infrastructure}` disambiguates `graph_signal == 0.0`. `GraphContextStrength {limited, moderate, rich}` describes data availability, not safety. | `domain/investigation/enums.py`, `services/graph/context.py`; `test_boundary_invariants.py`, `test_insufficient_evidence.py` |
| **GraphSAGE features** | 27-dim dense node vector + hashed categoricals (256 buckets); node-type one-hot and edge-type embedding indexed against the frozen `NODE_TYPE_ORDER` / `EDGE_TYPE_ORDER` (see manifest). Edges emitted **both directions**; the reverse copy carries the **same** `edge_type` (orientation not encoded). The target node receives its own neighbourhood in message passing. | `ml/graphsage/features.py`, `ml/graphsage/input_builder.py`; `test_features.py`, `test_message_passing_reaches_target.py` |
| **Transformer tokenizer** | `CharTokenizer` — fixed character set (ASCII lower/upper + digits + RFC 3986 reserved/unreserved punctuation), `vocab_size = 89`, `<pad>=0 <unk>=1 <cls>=2`. Deterministic, no fitting step. `vocab_fingerprint` (see manifest) is stored in every semantic checkpoint and verified on load. | `ml/semantic/tokenizer.py`; `test_tokenizer.py` |
| **Transformer truncation** | Keep `<cls>` + the first `max_sequence_length - 1 = 255` characters; out-of-vocab character → `<unk>`. Truncation is from the **end** (hostname-first bias). | `ml/semantic/tokenizer.py`, `ml/semantic/model.py`; `test_input.py`, `test_pipeline_input.py` |
| **Chronological splitting** | `reference_time <= train_end` → TRAIN; `train_end < rt <= validation_end` → VALIDATION; `rt > validation_end` → TEST. Boundaries from the eligible samples' own `reference_time` quantiles: `train_fraction = 0.70`, `validation_fraction = 0.15`. | `ml/dataset/splits.py`; `test_splits.py`, `test_temporal.py` |
| **Threshold selection** | On the **validation split only**, frozen before the test split is touched. Criteria: `max_f1` (default) or `target_recall` (default target 0.9). | `ml/dataset` / `ml/metrics`, `ml/experiments/config.py`; `test_threshold.py` |
| **Metrics** | `precision, recall, f1, accuracy, roc_auc, pr_auc, confusion_matrix`. Primary comparison is the **joint** subset (samples with both a graph and a semantic prediction); also broken out by cold-start / graph-context group and full-coverage vs joint. | `ml/metrics.py`, `ml/experiments/`; `test_metrics.py`, `test_stats.py`, `test_coverage.py` |
| **Experiment alignment** | Same samples → one shared split → per-sample-aligned predictions across modalities. RUN B can never consume RUN A's artifacts (`experiment_id`-scoped directories, refuse-on-exists). | `ml/experiments/alignment.py`, `ml/experiments/artifacts.py`; `test_alignment.py`, `test_artifact_reconstruction.py` |
| **Artifact format** | See §5 and the manifest. Fixed file set per `experiment_id` directory; `run_metadata.json` carries the code commit, dataset fingerprint, seed and split counts. | `ml/experiments/artifacts.py`; `test_artifact_reconstruction.py`, `test_manifest.py` |

## 2. Canonical dataset schema (v1)

The labelled-sample record consumed by the pipeline is
`ml.dataset.normalize.NormalizedSample`. Required canonical fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `sample_id` | `str` | Stable unique id for the sample. |
| `url` | via `normalized_url.canonical` (`NormalizedUrl`) | The normalized target URL (see §1 URL normalization). |
| `target_domain` | `str` | Canonical registrable target domain. |
| `reference_time` | `datetime` (tz-aware UTC) | The instant the sample's label is *about* — the temporal-filter cutoff. |
| `reference_time_confidence` | `TemporalConfidence` | How well `reference_time` is known (e.g. exact vs collection-time). |
| `label` | `Label` | The ground-truth class. |
| `source` | `str` | The dataset/feed the sample came from. |
| `source_id` | `str \| None` | The sample's id *within* that source, when available. |

Also present: `observed_at: datetime | None`, `collected_at: datetime`
(collection time — treated per `TemporalSplitConfig.include_collection_time_samples`).

**No dataset data is created by this baseline.** Real collection is a
separate, later step.

## 3. Model configuration (v1)

Exact values in `research-baseline-v1.json`. Summary:

- **GraphSAGE** — inductive typed GraphSAGE, **not hyperparameter-tuned**:
  `num_layers = 2`, `fanout = (10, 10)`, `hidden = 32`, `embedding = 16`,
  `categorical_embedding = 8`, `hash_buckets = 256`, `node_feature_dim = 27`,
  `num_edge_types = 8`, `seed = 1337`. Supervised head: `lr = 0.01`,
  `weight_decay = 1e-4`, `epochs = 30`, `batch_size = 8`, early stopping
  `patience = 5`, `classifier_hidden = 16`.
- **Transformer** — character-level encoder-only, CPU-only, no pretrained
  weights: `vocab_size = 89`, `max_sequence_length = 256`, `embedding = 64`,
  `num_layers = 2`, `num_heads = 4`, `feed_forward = 128`, `dropout = 0.1`,
  `seed = 1337`. Same supervised-head hyperparameters as GraphSAGE.
- **Feature schema fingerprint**: see manifest (`feature_schema_fingerprint`).
- **Tokenizer vocabulary fingerprint**: see manifest
  (`transformer.tokenizer.vocab_fingerprint`).
- **Checkpoint format**: version `1`. `<path>.pt` = `state_dict()` only
  (`weights_only` load); `<path>.json` = `{format_version, config, saved_at,
  extra}` (+ `vocab_fingerprint` for semantic). A mismatched
  `format_version` or `vocab_fingerprint` refuses to load.
- **Edge / reverse-edge semantics**: every edge is emitted in both
  directions for message passing; the reverse copy carries the **same**
  `edge_type` — orientation is deliberately not represented in the edge-type
  embedding (adding forward/reverse types would resize the embedding table
  and invalidate every checkpoint).

## 4. Temporal methodology (v1)

This is the methodology for the first real experiment.

- **Chronological split** by `reference_time` — see §1. No shuffling, no
  random split, no target leakage across the boundary.
- **Train boundary** `train_end`, **validation boundary** `validation_end`:
  derived from the eligible samples' `reference_time` distribution
  (`train_fraction = 0.70`, `validation_fraction = 0.15`), or set explicitly
  via `TemporalSplitConfig`.
- **`graph_at_time` semantics**: a sample's graph is the full observed graph
  cut down to entities with a known `first_seen <= reference_time`.
- **Unknown-timestamp exclusion**: `first_seen is None` is never admitted to
  a historical reconstruction and never backfilled.
- **Collection-time treatment**: samples whose `reference_time_confidence` is
  collection-time are eligible only when
  `TemporalSplitConfig.include_collection_time_samples` is set.
- **Future-evidence exclusion**: the temporal filter is the *single*
  cut-down point; evidence dated after `reference_time` never enters a
  sample, in either modality.

## 5. Artifact / reproducibility format (v1)

Per experiment: `<artifacts-dir>/experiments/<experiment_id>/` containing
`config.json`, `run_metadata.json`, `split_summary.json`, `manifest.jsonl`,
`metrics.json`, `comparison_predictions.jsonl`,
`graph_test_predictions.jsonl`, `semantic_test_predictions.jsonl`,
`error_analysis.json`, `coverage.json`, `disagreement.json`, `README.md`
(stamped synthetic when synthetic), `graph_model.{pt,json}`,
`semantic_model.{pt,json}`.

`run_metadata.json` records: `experiment_id`, `written_at`, `code` (git
commit + dirty flag), `python_version`, `library_versions`,
`dataset_fingerprint` (sha256 over each sample's `sample_id, target_domain,
label, reference_time, reference_time_confidence` — order-independent),
`random_seed`, `sample_counts` (total/train/validation/test).

**Reconstructable from**: code commit + dataset fingerprint + random seed +
`config.json` (carries the feature schema) + the semantic checkpoint's
`vocab_fingerprint` + `split_summary.json` + the selected thresholds +
`metrics.json`.

## 6. Implementation-sanity results

`backend/baseline-implementation-sanity/` holds one **synthetic**,
deterministic end-to-end run (GraphSAGE + Transformer + graph-vs-semantic
comparison + artifact writing + checkpoint round-trip). 30 synthetic
samples, 3 epochs, small test config.

**These numbers are not phishing performance and must never be quoted as a
result.** They exist only to prove the pipeline executes deterministically
at the baseline commit.

## 7. Freeze rule

After `research-baseline-v1`, **any change that affects**:

- labels
- preprocessing
- graph schema
- evidence semantics
- timestamps
- temporal filtering
- feature schema
- tokenizer
- model architecture
- split methodology
- metrics
- threshold policy
- fusion

**requires a new baseline version** — `research-baseline-v2`,
`research-baseline-v3`, … — with its own manifest, its own tag, and its own
re-run of the verification in §8 of the freeze procedure.

Cosmetic / UI / documentation changes that do **not** change data semantics
can land on `main` without a new baseline. When in doubt, cut a new
baseline.
