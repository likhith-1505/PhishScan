"""`LiveEnrichmentGraphProvider` — builds an `InfrastructureGraph` for a
training sample from today's live enrichment.

Lives here, under `services/graph/`, rather than under `ml/dataset/`, on
purpose: it wraps `EnrichmentService` (network-calling providers) and
`GraphBuilder`, and `ml/dataset/` never imports either — see
`ml.dataset.graph_provider`'s docstring for the full boundary rationale.
This class satisfies `ml.dataset.graph_provider.GraphProvider` structurally
(a `Protocol`, so no inheritance is needed) without `services/` having to
depend on `ml/` for anything beyond that one type-checking import.

**The honest limitation this exists to make visible, not hide:** this
provider can only ever describe *today's* infrastructure state — DNS,
RDAP, crt.sh, and Team Cymru answer "what is true right now", never "what
was true on some past `reference_time`". This repository has no historical
enrichment archive to query instead. Concretely:

- Every node/edge this produces gets `first_seen` set to when this lookup
  actually ran (`EnrichmentSource.retrieved_at`, the same field the live
  investigation pipeline already uses — see `services/graph/builder.py`).
- When a training sample's `reference_time` is genuinely historical (a
  PhishTank report from years ago, say), `ml.dataset.temporal.graph_at_time`
  will correctly and conservatively filter out most or all of this
  provider's evidence — every node's `first_seen` (today) is *after* that
  `reference_time`, so `is_observed_by` excludes it by the same rule that
  keeps a genuine future-dated node out of an earlier sample. That's not a
  bug in the filter; it's the filter doing exactly what it's supposed to
  when handed evidence that doesn't actually describe the requested time.
- This provider is therefore only meaningfully usable for samples whose
  `reference_time` is close to "now" — recent or newly-submitted URLs — not
  for a rigorous historical backtest. Don't reach for it to build a
  training set spanning years of history; there is currently no component
  in this codebase that can do that honestly.

Not exercised by the default test suite with real network access — see
`tests/test_live_graph_provider.py`, which wires this against the existing
mock providers (the same ones `PHISHSCAN_ENRICHMENT_MODE=mock` uses),
exactly like every other provider-facing test in this project.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime

from domain.infrastructure.models import InfrastructureGraph
from services.enrichment.service import EnrichmentService
from services.graph.builder import GraphBuilder

logger = logging.getLogger("phishscan.ml.dataset")


class LiveEnrichmentGraphProvider:
    def __init__(self, enrichment_service: EnrichmentService, graph_builder: GraphBuilder | None = None) -> None:
        self._enrichment_service = enrichment_service
        self._graph_builder = graph_builder or GraphBuilder()

    def get_graph(self, target_domain: str, reference_time: datetime) -> InfrastructureGraph | None:
        """`reference_time` is accepted only to satisfy `GraphProvider` —
        it has no effect on what gets fetched (see module docstring). Runs
        the async `EnrichmentService.enrich()` to completion via
        `asyncio.run`, so this must be called from synchronous
        dataset-preparation code, never from inside an already-running
        event loop (e.g. never from within the FastAPI app itself — this
        class has no involvement in the live API).
        """
        del reference_time
        try:
            enrichment = asyncio.run(self._enrichment_service.enrich(target_domain))
        except Exception:
            logger.exception("live_graph_provider enrichment failed", extra={"target_domain": target_domain})
            return None
        return self._graph_builder.build(target_domain, enrichment)
