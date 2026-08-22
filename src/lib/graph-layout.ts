import dagre from "@dagrejs/dagre";
import type { Edge, Node } from "reactflow";
import { Position } from "reactflow";
import type { InfrastructureGraph, InfrastructureRelation } from "@/types/investigation";

/**
 * Deterministic, topology-aware layout via dagre — replaces the earlier
 * hand-rolled "one column per node type" placement. dagre lays the graph out
 * as a directed hierarchy rooted at whichever node has no incoming edges
 * (the subject domain, in every real investigation graph the backend
 * produces), so the target stays structurally central and infrastructure
 * fans out around it instead of being bucketed into arbitrary lanes.
 *
 * Chosen over elkjs: dagre is smaller, has no async/worker setup, and is
 * more than sufficient at this graph's scale (a few dozen nodes at most —
 * see backend/README.md's "Sparse graph behaviour").
 */
const NODE_WIDTH = 190;
const NODE_HEIGHT_BASE = 56;
const NODE_HEIGHT_WITH_SEVERITY = 76;

export interface LayoutInput {
  id: string;
  hasSeverity: boolean;
}

/**
 * Runs dagre once for a given node/edge set and returns absolute positions.
 * Callers memoize this by a stable signature of the graph's node/edge ids —
 * see `graphSignature` — so re-layout only happens when the graph itself
 * changes, never on selection/hover state.
 */
export function computeDagreLayout(
  nodes: LayoutInput[],
  edges: { source: string; target: string }[],
): Map<string, { x: number; y: number }> {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: "LR", nodesep: 28, ranksep: 110, marginx: 24, marginy: 24 });

  for (const node of nodes) {
    g.setNode(node.id, {
      width: NODE_WIDTH,
      height: node.hasSeverity ? NODE_HEIGHT_WITH_SEVERITY : NODE_HEIGHT_BASE,
    });
  }
  for (const edge of edges) {
    // dagre silently no-ops on an edge referencing an unknown node, but
    // guard explicitly so a dangling edge in backend data can never throw.
    if (g.hasNode(edge.source) && g.hasNode(edge.target)) {
      g.setEdge(edge.source, edge.target);
    }
  }

  dagre.layout(g);

  const positions = new Map<string, { x: number; y: number }>();
  for (const node of nodes) {
    const laidOut = g.node(node.id);
    // dagre positions are node *centers*; React Flow positions are the
    // top-left corner — convert once here so callers never have to think
    // about it.
    positions.set(node.id, {
      x: (laidOut?.x ?? 0) - NODE_WIDTH / 2,
      y: (laidOut?.y ?? 0) - (node.hasSeverity ? NODE_HEIGHT_WITH_SEVERITY : NODE_HEIGHT_BASE) / 2,
    });
  }
  return positions;
}

/** LR layout: source handle on the right, target handle on the left. */
export const SOURCE_HANDLE_POSITION = Position.Right;
export const TARGET_HANDLE_POSITION = Position.Left;

/** A stable string identity for a graph's node/edge id set — the memoization key for layout. */
export function graphSignature(graph: InfrastructureGraph): string {
  return `${graph.nodes.map((n) => n.id).join(",")}|${graph.edges.map((e) => e.id).join(",")}`;
}

/**
 * Groups the backend's real relationship vocabulary into the four filter
 * buckets the graph's Filters control exposes. Purely a display grouping —
 * it never changes what relation is actually stored on an edge.
 */
export type EdgeCategory = "dns" | "network" | "certificate" | "registration";

export const EDGE_CATEGORY: Record<InfrastructureRelation, EdgeCategory> = {
  resolves_to: "dns",
  delegated_to: "dns",
  announced_by: "network",
  presents_cert: "certificate",
  observed_in_ct: "certificate",
  shares_san: "certificate",
  registered_with: "registration",
  structurally_identical_to: "registration",
};

export const EDGE_CATEGORY_LABEL: Record<EdgeCategory, string> = {
  dns: "DNS",
  network: "Network",
  certificate: "Certificate",
  registration: "Registration",
};

/**
 * Removes structurally invalid entries defensively before they ever reach
 * React Flow / dagre — a dangling edge (referencing a node id not present in
 * `nodes`), a duplicate node id, or a duplicate edge id could otherwise
 * cause dagre to throw or React to warn about duplicate keys. The backend's
 * Zod-validated contract shouldn't produce these, but this is cheap
 * insurance against a future schema drift crashing the whole investigation
 * page instead of degrading gracefully. Also reports what it dropped (never
 * silently) so the graph panel can show "Invalid relationship data" rather
 * than pretending nothing was wrong.
 */
export interface SanitizedGraph {
  graph: InfrastructureGraph;
  droppedNodeCount: number;
  droppedEdgeCount: number;
}

export function sanitizeGraph(graph: InfrastructureGraph): SanitizedGraph {
  const seenNodeIds = new Set<string>();
  const nodes = graph.nodes.filter((node) => {
    if (seenNodeIds.has(node.id)) return false;
    seenNodeIds.add(node.id);
    return true;
  });

  const seenEdgeIds = new Set<string>();
  const edges = graph.edges.filter((edge) => {
    if (seenEdgeIds.has(edge.id)) return false;
    if (!seenNodeIds.has(edge.source) || !seenNodeIds.has(edge.target)) return false;
    seenEdgeIds.add(edge.id);
    return true;
  });

  return {
    graph: { nodes, edges },
    droppedNodeCount: graph.nodes.length - nodes.length,
    droppedEdgeCount: graph.edges.length - edges.length,
  };
}

export type { Node, Edge };
