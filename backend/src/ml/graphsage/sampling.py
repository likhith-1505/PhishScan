"""Bounded neighbour sampling for one GraphSAGE layer.

This is a simplified, single-graph sampler suitable for the small,
per-investigation graphs this project actually produces (a few dozen
nodes) — not the large-scale minibatch neighbour loader (e.g. PyTorch
Geometric's `NeighborLoader`) designed for planet-scale graphs spanning
millions of nodes across a shared adjacency structure. For every node
acting as a message *target*, at most `fanout` incoming edges are kept,
sampled uniformly without replacement; a node with fewer than `fanout`
neighbours keeps all of them (sampling never invents neighbours — see
`backend/README.md`'s "sparse graph" section).

Deterministic given a seeded `torch.Generator` — the same graph, fanout,
and generator state always produce the same sampled edge set.
"""

from __future__ import annotations

import torch


def sample_neighbors(
    edge_index: torch.Tensor,
    edge_type: torch.Tensor,
    *,
    num_nodes: int,
    fanout: int,
    generator: torch.Generator,
) -> tuple[torch.Tensor, torch.Tensor]:
    """Return `(sampled_edge_index, sampled_edge_type)`, each a subset of the
    input rows/entries, with at most `fanout` incoming edges per target node.

    `fanout <= 0` is treated as "no bound" (keep every edge) — a deliberate
    escape hatch for tests and for small graphs where sampling is a no-op
    anyway, not a silent default.
    """
    num_edges = edge_index.shape[1]
    if fanout <= 0 or num_edges == 0:
        return edge_index, edge_type

    targets = edge_index[1]
    keep = torch.zeros(num_edges, dtype=torch.bool)

    for node in range(num_nodes):
        incoming = (targets == node).nonzero(as_tuple=True)[0]
        if incoming.numel() == 0:
            continue
        if incoming.numel() <= fanout:
            keep[incoming] = True
            continue
        perm = torch.randperm(incoming.numel(), generator=generator)[:fanout]
        keep[incoming[perm]] = True

    return edge_index[:, keep], edge_type[keep]
