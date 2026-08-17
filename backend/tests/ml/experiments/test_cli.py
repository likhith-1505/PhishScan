"""`ml.experiments.compare_modalities` — the real-dataset execution path
(spec section 16). Exercised here against local CSV fixtures and
`--enrichment-mode mock` — no real network access, consistent with every
other test in this project — proving the CLI itself is wired correctly,
not that it produces a real result (it still wouldn't, even here: these
are tiny synthetic CSVs, not a real dataset).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ml.experiments import compare_modalities


class TestBuildArgParser:
    def test_defaults(self) -> None:
        args = compare_modalities.build_arg_parser().parse_args([])
        assert args.enrichment_mode is None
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
        # LiveEnrichmentGraphProvider (used here with --enrichment-mode
        # mock) can only ever describe "now" — see its own docstring. Every
        # sample's reference_time must therefore be at or after the moment
        # this test actually runs, or graph_at_time would correctly (and
        # unhelpfully, for a smoke test) filter every graph node out. Using
        # near-future timestamps is a test-only artifact of that
        # limitation, not a claim these represent real historical data.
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
                "--enrichment-mode",
                "mock",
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
