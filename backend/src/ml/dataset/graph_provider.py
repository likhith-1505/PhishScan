"""`GraphProvider` — the seam between "a normalized sample" and "an
`InfrastructureGraph` to train on", deliberately abstract.

`TemporalSampleBuilder` (`temporal.py`) depends only on this `Protocol`, not
on any concrete way of obtaining a graph. That split matters for exactly
the reason section 24/25 of this milestone's spec calls out: this
repository has no historical enrichment archive, so there is no way to
honestly reconstruct "what DNS/RDAP/crt.sh would have shown for this domain
on this historical date." Two implementations exist:

- `SyntheticGraphProvider` (this module) — a plain in-memory lookup table
  from target domain to a pre-built `InfrastructureGraph`. Fully
  deterministic, fully offline, used by every test in this package and by
  the synthetic end-to-end experiment. This is the only provider this
  milestone's automated tests ever exercise.
- `services.graph.live_graph_provider.LiveEnrichmentGraphProvider` — wraps
  the real `EnrichmentService` + `GraphBuilder` to build a graph from
  *today's* live infrastructure state. Lives under `services/graph/`, not
  under `ml/`, specifically so `ml/dataset/` itself never imports
  `services.enrichment` or `providers/` — see that module's docstring for
  the honest limitation this implies (a graph built "live" for a
  historical `reference_time` reflects today, not that date, and
  `graph_at_time` will correctly and conservatively filter most or all of
  it out when the two are far apart).

Nothing in `ml/dataset/` ever imports the live implementation; a caller
wires whichever `GraphProvider` it wants at the call site.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable

from domain.infrastructure.models import InfrastructureGraph


@runtime_checkable
class GraphProvider(Protocol):
    def get_graph(self, target_domain: str, reference_time: datetime) -> InfrastructureGraph | None:
        """Return an `InfrastructureGraph` for `target_domain`, or `None` if
        this provider has nothing for it. The returned graph is **not**
        assumed to already be temporally filtered to `reference_time` — the
        caller (`temporal.py::TemporalSampleBuilder`) applies
        `graph_at_time()` afterwards; a provider is free to hand back a
        graph containing evidence from any time, including the future
        relative to `reference_time`, and rely on that downstream filter.
        """
        ...


@dataclass(frozen=True)
class SyntheticGraphProvider:
    """A fixed, in-memory `{target_domain: InfrastructureGraph}` table —
    deterministic, offline, no network, no enrichment dependency of any
    kind. `reference_time` is accepted (to satisfy `GraphProvider`) but
    ignored: this provider always returns the one graph configured for a
    domain, whatever it contains (including deliberately future-dated
    nodes/edges, for leakage tests) — temporal correctness is entirely
    `graph_at_time`'s job, applied by the caller.
    """

    graphs: dict[str, InfrastructureGraph] = field(default_factory=dict)

    def get_graph(self, target_domain: str, reference_time: datetime) -> InfrastructureGraph | None:
        del reference_time  # unused — see class docstring
        return self.graphs.get(target_domain)
