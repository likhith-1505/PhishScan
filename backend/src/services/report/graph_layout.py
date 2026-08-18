"""A minimal, deterministic layered layout for the report's graph page.

Not the frontend's dagre layout (that's a JS-only dependency) and not
force-directed — a report page needs the same guarantee the frontend graph
canvas does: the target stays put and the same investigation always
produces the same picture. A breadth-first layering from the subject node
achieves that with no extra dependency.
"""

from __future__ import annotations

from collections import deque

from domain.infrastructure.models import InfrastructureGraph


def layout_graph(graph: InfrastructureGraph) -> dict[str, tuple[int, int]]:
    """Returns `node_id -> (column, row)` grid coordinates.

    Column 0 is always the subject node (if one exists); every other node's
    column is its BFS distance from it, so infrastructure fans out left to
    right exactly as the frontend's canvas does. Nodes unreachable from the
    subject (there are none in any graph `GraphBuilder` currently produces,
    but nothing here assumes that) get appended in trailing columns rather
    than dropped.
    """
    if not graph.nodes:
        return {}

    subject_id = next((n.id for n in graph.nodes if n.is_subject), graph.nodes[0].id)

    adjacency: dict[str, set[str]] = {n.id: set() for n in graph.nodes}
    for edge in graph.edges:
        if edge.source in adjacency and edge.target in adjacency:
            adjacency[edge.source].add(edge.target)
            adjacency[edge.target].add(edge.source)

    column_of: dict[str, int] = {subject_id: 0}
    queue: deque[str] = deque([subject_id])
    while queue:
        current = queue.popleft()
        for neighbor in adjacency[current]:
            if neighbor not in column_of:
                column_of[neighbor] = column_of[current] + 1
                queue.append(neighbor)

    next_trailing_column = max(column_of.values(), default=-1) + 1
    for node in graph.nodes:
        if node.id not in column_of:
            column_of[node.id] = next_trailing_column
            next_trailing_column += 1

    row_in_column: dict[int, int] = {}
    positions: dict[str, tuple[int, int]] = {}
    for node in graph.nodes:
        column = column_of[node.id]
        row = row_in_column.get(column, 0)
        row_in_column[column] = row + 1
        positions[node.id] = (column, row)

    return positions
