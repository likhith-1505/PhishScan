from __future__ import annotations

import torch

from ml.graphsage.sampling import sample_neighbors


def _star_graph(num_neighbors: int) -> tuple[torch.Tensor, torch.Tensor]:
    """`num_neighbors` nodes (1..num_neighbors) all pointing at node 0."""
    sources = torch.arange(1, num_neighbors + 1, dtype=torch.long)
    targets = torch.zeros(num_neighbors, dtype=torch.long)
    edge_index = torch.stack([sources, targets])
    edge_type = torch.zeros(num_neighbors, dtype=torch.long)
    return edge_index, edge_type


class TestSampleNeighbors:
    def test_keeps_all_edges_when_under_fanout(self) -> None:
        edge_index, edge_type = _star_graph(3)
        generator = torch.Generator().manual_seed(0)

        sampled_index, sampled_type = sample_neighbors(
            edge_index, edge_type, num_nodes=4, fanout=10, generator=generator
        )

        assert sampled_index.shape[1] == 3

    def test_bounds_to_fanout_when_over(self) -> None:
        edge_index, edge_type = _star_graph(20)
        generator = torch.Generator().manual_seed(0)

        sampled_index, sampled_type = sample_neighbors(
            edge_index, edge_type, num_nodes=21, fanout=5, generator=generator
        )

        assert sampled_index.shape[1] == 5
        assert sampled_type.shape[0] == 5

    def test_never_invents_neighbours(self) -> None:
        """The sampled edge set is always a strict subset of the input — never more edges than existed."""
        edge_index, edge_type = _star_graph(7)
        generator = torch.Generator().manual_seed(1)

        sampled_index, _ = sample_neighbors(edge_index, edge_type, num_nodes=8, fanout=3, generator=generator)

        sampled_pairs = {(int(s), int(t)) for s, t in zip(sampled_index[0].tolist(), sampled_index[1].tolist(), strict=True)}
        original_pairs = {(int(s), int(t)) for s, t in zip(edge_index[0].tolist(), edge_index[1].tolist(), strict=True)}
        assert sampled_pairs <= original_pairs

    def test_deterministic_given_the_same_generator_state(self) -> None:
        edge_index, edge_type = _star_graph(20)

        first_index, _ = sample_neighbors(
            edge_index, edge_type, num_nodes=21, fanout=5, generator=torch.Generator().manual_seed(42)
        )
        second_index, _ = sample_neighbors(
            edge_index, edge_type, num_nodes=21, fanout=5, generator=torch.Generator().manual_seed(42)
        )

        assert torch.equal(first_index, second_index)

    def test_zero_edges_returns_empty_tensors(self) -> None:
        edge_index = torch.zeros((2, 0), dtype=torch.long)
        edge_type = torch.zeros((0,), dtype=torch.long)
        generator = torch.Generator().manual_seed(0)

        sampled_index, sampled_type = sample_neighbors(
            edge_index, edge_type, num_nodes=1, fanout=5, generator=generator
        )

        assert sampled_index.shape == (2, 0)
        assert sampled_type.shape == (0,)

    def test_non_positive_fanout_means_no_bound(self) -> None:
        edge_index, edge_type = _star_graph(20)
        generator = torch.Generator().manual_seed(0)

        sampled_index, _ = sample_neighbors(edge_index, edge_type, num_nodes=21, fanout=0, generator=generator)

        assert sampled_index.shape[1] == 20
