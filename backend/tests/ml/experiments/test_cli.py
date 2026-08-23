"""`ml.experiments.compare_modalities` — the real-dataset execution path
(spec section 16). Exercised against local CSV fixtures with the graph
provider explicitly replaced by a simulated one, so the CLI wiring is proven
without touching the network. It is not proof the CLI produces a real result
— it would not, even here: these are tiny synthetic CSVs, not a dataset.

The substitution is done by monkeypatching `_build_graph_provider`, which is
the only place live providers are constructed. That is deliberate: the
production function itself has no mode switch to reach for, so a test has to
override it from the outside rather than ask it politely.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ml.experiments import compare_modalities


class TestBuildArgParser:
    def test_defaults(self) -> None:
        args = compare_modalities.build_arg_parser().parse_args([])
        # `--enrichment-mode` is gone: the experiment builds its graph
        # provider from live providers unconditionally. Running an experiment
        # over fabricated infrastructure would produce a report that looks
        # like a measurement and is not one.
        assert not hasattr(args, "enrichment_mode")
        assert args.artifacts_dir == "artifacts"
        assert args.threshold_criterion == "max_f1"
        assert args.seed == 1337


class TestMainWithNoSourcesConfigured:
    def test_exits_nonzero_and_explains_why(self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
        monkeypatch.delenv("PHISHSCAN_ML_PHISHTANK_ENABLED", raising=False)
        monkeypatch.delenv("PHISHSCAN_ML_OPENPHISH_ENABLED", raising=False)

        exit_code = compare_modalities.main([])

        assert exit_code == 1
        captured = capsys.readouterr()
        assert "No dataset sources are configured" in captured.err
        assert "fabricated" in captured.err


class TestMainWithConfiguredSources:
    def test_full_run_against_local_csv_fixtures_produces_artifacts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # LiveEnrichmentGraphProvider can only ever describe "now" — see its
        # own docstring. Every
        # sample's reference_time must therefore be at or after the moment
        # this test actually runs, or graph_at_time would correctly (and
        # unhelpfully, for a smoke test) filter every graph node out. Using
        # near-future timestamps is a test-only artifact of that
        # limitation, not a claim these represent real historical data.
        # Replace the live provider construction outright — `compare_modalities`
        # builds real DNS/RDAP/TLS/crt.sh clients unconditionally now, and this
        # smoke test must not depend on the network or on crt.sh being up.
        from services.enrichment.service import EnrichmentService
        from services.graph.builder import GraphBuilder
        from services.graph.live_graph_provider import LiveEnrichmentGraphProvider
        from tests.fixtures.simulated.asn_provider import MockAsnProvider
        from tests.fixtures.simulated.ct_provider import MockCertificateTransparencyProvider
        from tests.fixtures.simulated.dns_provider import MockDnsProvider
        from tests.fixtures.simulated.rdap_provider import MockRdapProvider
        from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider

        monkeypatch.setattr(
            compare_modalities,
            "_build_graph_provider",
            lambda: LiveEnrichmentGraphProvider(
                EnrichmentService(
                    dns_provider=MockDnsProvider(),
                    rdap_provider=MockRdapProvider(),
                    certificate_provider=MockCertificateTransparencyProvider(),
                    asn_provider=MockAsnProvider(),
                    tls_provider=MockTlsCertificateProvider(),
                ),
                GraphBuilder(),
            ),
        )

        base = datetime.now(UTC) + timedelta(days=1)

        def _timestamp(i: int) -> str:
            return (base + timedelta(days=i)).isoformat()

        phishtank_csv = tmp_path / "phishtank.csv"
        phishtank_csv.write_text(
            "phish_id,url,submission_time\n"
            + "\n".join(f"{i},https://phish-{i}.example/login,{_timestamp(i)}" for i in range(10))
            + "\n"
        )

        legitimate_csv = tmp_path / "legitimate.csv"
        legitimate_csv.write_text(
            "id,url,label,observed_at\n"
            + "\n".join(f"{i},https://legit-{i}.example/,legitimate,{_timestamp(i)}" for i in range(10))
            + "\n"
        )

        monkeypatch.setenv("PHISHSCAN_ML_PHISHTANK_ENABLED", "true")
        monkeypatch.setenv("PHISHSCAN_ML_PHISHTANK_PATH", str(phishtank_csv))

        artifacts_dir = tmp_path / "artifacts"
        exit_code = compare_modalities.main(
            [
                "--experiment-id",
                "cli-test",
                "--artifacts-dir",
                str(artifacts_dir),
                "--generic-csv-name",
                "legit_source",
                "--generic-csv-path",
                str(legitimate_csv),
                "--epochs",
                "2",
                "--seed",
                "1",
            ]
        )

        assert exit_code == 0
        assert (artifacts_dir / "experiments" / "cli-test" / "config.json").exists()
        assert (artifacts_dir / "experiments" / "cli-test" / "comparison_predictions.jsonl").exists()
