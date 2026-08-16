"""Inductive GraphSAGE over PhishScan's canonical infrastructure graph.

Architectural boundary (see `backend/README.md`'s "GraphSAGE" section for
the full picture):

    Provider -> Enrichment -> InfrastructureGraph
        -> GraphFeatureEncoder -> GraphSAGEInputBuilder -> GraphSAGE
        -> GraphEmbeddingResult

This package depends on `domain.infrastructure` (the product graph model)
and nothing else from the rest of the backend — never on `providers/`,
`services/enrichment/`, or `services/investigation/`. It has no idea DNS,
RDAP, crt.sh, or Team Cymru exist; it only ever reads an already-built
`InfrastructureGraph`. That boundary is what lets this module be tested,
versioned, and reasoned about independently of how the graph was populated.

This milestone stops at the target-domain embedding. It does not fuse this
with a semantic/URL model, does not run a fusion gate, and does not produce
a phishing probability — see the module docstrings in `embedding.py` and
`inference.py` for exactly what is and isn't in scope here.
"""
