from __future__ import annotations

from datetime import UTC, datetime

from ml.dataset.graph_provider import GraphProvider, SyntheticGraphProvider
from tests.ml.dataset.conftest import REFERENCE_TIME, trivial_graph


class TestSyntheticGraphProvider:
    def test_returns_the_configured_graph_for_a_known_domain(self) -> None:
        graph = trivial_graph("example.com")
        provider = SyntheticGraphProvider(graphs={"example.com": graph})
        assert provider.get_graph("example.com", REFERENCE_TIME) is graph

    def test_returns_none_for_an_unknown_domain(self) -> None:
        provider = SyntheticGraphProvider(graphs={})
        assert provider.get_graph("unknown.example", REFERENCE_TIME) is None

    def test_satisfies_the_graph_provider_protocol(self) -> None:
        provider = SyntheticGraphProvider()
        assert isinstance(provider, GraphProvider)

    def test_ignores_reference_time_and_returns_whatever_was_configured(self) -> None:
        """Documented behaviour — see the class docstring: temporal
        correctness is graph_at_time's job, applied by the caller, not this
        provider's."""
        graph = trivial_graph("example.com")
        provider = SyntheticGraphProvider(graphs={"example.com": graph})
        far_future = datetime(2999, 1, 1, tzinfo=UTC)
        assert provider.get_graph("example.com", far_future) is graph
