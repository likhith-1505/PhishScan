"""`python -m ml.experiments.compare_modalities` — the real-dataset
execution path for the graph-vs-semantic comparison.

This is a composition-root script, not a library module — it's the one
place in this milestone allowed to import concrete providers and the real
`EnrichmentService`/`GraphBuilder`, the same role `app/dependencies.py`
plays for the live API (see that file's own docstring). Nothing in
`ml/experiments/experiment.py` or `ml/experiments/alignment.py` imports any
of that; they take a `GraphProvider` as a parameter and don't know or care
how the caller built one.

Requires no proprietary or externally-downloaded data to exist in this
repository: every dataset source is off unless explicitly configured (see
`ml.dataset.config.DatasetPipelineConfig` and this script's own
`--generic-csv-*` flags for supplying a legitimate-URL source through
`GenericCsvAdapter`), and running with nothing configured exits cleanly
with an explanatory message rather than fabricating data.

Example:

    PHISHSCAN_ML_PHISHTANK_ENABLED=true PHISHSCAN_ML_PHISHTANK_PATH=/data/phishtank.csv \\
    python -m ml.experiments.compare_modalities \\
        --generic-csv-name legitimate --generic-csv-path /data/legitimate.csv \\
        --experiment-id my-comparison
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from config.settings import get_settings
from ml.dataset.adapters.base import DatasetSourceConfig
from ml.dataset.adapters.generic_csv import GenericCsvAdapter
from ml.dataset.adapters.openphish import OpenPhishAdapter
from ml.dataset.adapters.phishtank import PhishTankAdapter
from ml.dataset.config import DatasetPipelineConfig
from ml.dataset.dedup import deduplicate
from ml.dataset.errors import DatasetError
from ml.dataset.graph_provider import GraphProvider
from ml.dataset.normalize import normalize_samples
from ml.dataset.splits import derive_boundaries_from_distribution
from ml.dataset.types import RawSample
from ml.experiments.artifacts import write_comparison_artifacts
from ml.experiments.config import ComparisonExperimentConfig
from ml.experiments.errors import ComparisonError
from ml.experiments.experiment import run_comparison_experiment
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.supervised_training import SupervisedTrainingConfig
from ml.graphsage.threshold import ThresholdCriterion
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.training import SemanticTrainingConfig
from providers.asn.client import RealAsnProvider
from providers.asn.interface import AsnProvider
from providers.asn.mock import MockAsnProvider
from providers.ct.crt_sh import RealCertificateTransparencyProvider
from providers.ct.interface import CertificateTransparencyProvider
from providers.ct.mock import MockCertificateTransparencyProvider
from providers.dns.interface import DnsProvider
from providers.dns.mock import MockDnsProvider
from providers.dns.resolver import RealDnsProvider
from providers.rdap.client import RealRdapProvider
from providers.rdap.interface import RdapProvider
from providers.rdap.mock import MockRdapProvider
from providers.tls.interface import TlsCertificateProvider
from providers.tls.live import RealTlsCertificateProvider
from providers.tls.mock import MockTlsCertificateProvider
from services.enrichment.service import EnrichmentService
from services.graph.builder import GraphBuilder
from services.graph.live_graph_provider import LiveEnrichmentGraphProvider

# The UCI adapter is deliberately never wired in here — it always raises;
# see ml/dataset/adapters/uci_phishing.py for the full explanation.
_KNOWN_ADAPTER_SOURCES = ("phishtank", "openphish")


def _load_raw_samples(dataset_config: DatasetPipelineConfig, generic_csv_name: str | None, generic_csv_path: str | None) -> list[RawSample]:
    adapters: list[PhishTankAdapter | OpenPhishAdapter | GenericCsvAdapter] = [
        PhishTankAdapter(config=dataset_config.source("phishtank")),
        OpenPhishAdapter(config=dataset_config.source("openphish")),
    ]
    if generic_csv_name and generic_csv_path:
        adapters.append(
            GenericCsvAdapter(name=generic_csv_name, config=DatasetSourceConfig(enabled=True, path=Path(generic_csv_path)))
        )

    raw_samples: list[RawSample] = []
    for adapter in adapters:
        if not adapter.config.enabled:
            continue
        try:
            raw_samples.extend(adapter.load())
        except DatasetError as exc:
            print(f"warning: source {adapter.name!r} failed to load: {exc}", file=sys.stderr)
    return raw_samples


def _build_graph_provider(enrichment_mode: str) -> GraphProvider:
    dns: DnsProvider
    rdap: RdapProvider
    ct: CertificateTransparencyProvider
    asn: AsnProvider
    tls: TlsCertificateProvider
    if enrichment_mode == "real":
        dns, rdap, ct, asn = RealDnsProvider(), RealRdapProvider(), RealCertificateTransparencyProvider(), RealAsnProvider()
        tls = RealTlsCertificateProvider()
    else:
        dns, rdap, ct, asn = MockDnsProvider(), MockRdapProvider(), MockCertificateTransparencyProvider(), MockAsnProvider()
        tls = MockTlsCertificateProvider()
    enrichment_service = EnrichmentService(
        dns_provider=dns, rdap_provider=rdap, certificate_provider=ct, asn_provider=asn, tls_provider=tls
    )
    return LiveEnrichmentGraphProvider(enrichment_service, GraphBuilder())


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Graph-only vs semantic-only comparison experiment (see ml/experiments/__init__.py)")
    parser.add_argument("--experiment-id", default=None, help="defaults to comparison-<UTC timestamp>")
    parser.add_argument("--enrichment-mode", choices=("mock", "real"), default=None, help="defaults to PHISHSCAN_ENRICHMENT_MODE")
    parser.add_argument("--artifacts-dir", default="artifacts")
    parser.add_argument("--generic-csv-name", default=None, help="name for an ad hoc GenericCsvAdapter source (e.g. a legitimate-URL CSV)")
    parser.add_argument("--generic-csv-path", default=None, help="path for the --generic-csv-name source")
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--threshold-criterion", choices=("max_f1", "target_recall"), default="max_f1")
    parser.add_argument("--target-recall", type=float, default=0.9)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    dataset_config = DatasetPipelineConfig.from_env()
    raw_samples = _load_raw_samples(dataset_config, args.generic_csv_name, args.generic_csv_path)
    if not raw_samples:
        print(
            "No dataset sources are configured/enabled. Set PHISHSCAN_ML_PHISHTANK_ENABLED/PATH, "
            "PHISHSCAN_ML_OPENPHISH_ENABLED/PATH, and/or --generic-csv-name/--generic-csv-path for a "
            "legitimate-URL source — see backend/README.md's 'Temporal dataset & training pipeline' section. "
            "Nothing was fabricated; there is simply nothing configured to compare.",
            file=sys.stderr,
        )
        return 1

    normalized, normalize_errors = normalize_samples(raw_samples)
    for error in normalize_errors:
        print(f"warning: {error}", file=sys.stderr)

    deduped = deduplicate(normalized)
    if not deduped.kept:
        print("No samples survived normalization/deduplication.", file=sys.stderr)
        return 1

    split_config = derive_boundaries_from_distribution(deduped.kept)

    settings = get_settings()
    enrichment_mode = args.enrichment_mode or settings.enrichment_mode
    graph_provider = _build_graph_provider(enrichment_mode)

    experiment_id = args.experiment_id or f"comparison-{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    threshold_criterion = ThresholdCriterion(args.threshold_criterion)

    config = ComparisonExperimentConfig(
        experiment_id=experiment_id,
        dataset_description=f"real dataset via configured adapters ({len(deduped.kept)} samples, enrichment_mode={enrichment_mode})",
        graph_encoder_config=GraphSAGEConfig(seed=args.seed),
        graph_training_config=SupervisedTrainingConfig(random_seed=args.seed, epochs=args.epochs),
        semantic_encoder_config=SemanticEncoderConfig(seed=args.seed),
        semantic_training_config=SemanticTrainingConfig(random_seed=args.seed, epochs=args.epochs),
        threshold_criterion=threshold_criterion,
        target_recall=args.target_recall,
        random_seed=args.seed,
    )

    try:
        result = run_comparison_experiment(deduped.kept, graph_provider, split_config, config)
    except ComparisonError as exc:
        # Most commonly EMPTY_SPLIT: the graph branch had no usable
        # train/validation samples after alignment — a real, honest
        # outcome, not a bug, when every sample's reference_time is far
        # from "now" and the configured GraphProvider can only describe
        # today's live state (see services.graph.live_graph_provider's
        # docstring). Reported plainly rather than crashing with a raw
        # traceback.
        print(f"Comparison experiment could not run: {exc}", file=sys.stderr)
        return 1

    artifact_dir = write_comparison_artifacts(Path(args.artifacts_dir), result)
    print(f"Wrote comparison artifacts to {artifact_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
