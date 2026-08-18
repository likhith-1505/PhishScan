"use client";

import { useCallback, useMemo, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Edge,
  Handle,
  Node,
  NodeProps,
  Position,
  ReactFlow,
} from "reactflow";
import "reactflow/dist/style.css";
import { X, FileKey, Globe, Landmark, Router, Server, Waypoints } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { cn } from "@/lib/utils";
import { RISK_CATEGORY_DISPLAY, SIGNAL_SEVERITY_DISPLAY } from "@/lib/risk";
import { RELATION_LABEL } from "@/lib/graph-labels";
import {
  InfrastructureGraph as InfrastructureGraphData,
  InfrastructureNodeType,
  RiskCategory,
  SignalSeverity,
} from "@/types/investigation";

const NODE_TYPE_ICON: Record<InfrastructureNodeType, typeof Globe> = {
  domain: Globe,
  ip: Server,
  asn: Waypoints,
  registrar: Landmark,
  tls_certificate: FileKey,
  nameserver: Router,
};

const NODE_TYPE_LABEL: Record<InfrastructureNodeType, string> = {
  domain: "Domain",
  ip: "IP address",
  asn: "ASN",
  registrar: "Registrar",
  tls_certificate: "TLS certificate",
  nameserver: "Nameserver",
};

/** What the node's primary label actually represents, per type — a certificate node's label is its issuer, not an arbitrary "value". */
const NODE_VALUE_LABEL: Record<InfrastructureNodeType, string> = {
  domain: "Value",
  ip: "Value",
  asn: "Value",
  registrar: "Value",
  tls_certificate: "Issuer",
  nameserver: "Value",
};

type GraphNodeData = {
  label: string;
  meta?: string;
  nodeType: InfrastructureNodeType;
  isSubject?: boolean;
  severity?: SignalSeverity | RiskCategory;
};

function severityDisplayFor(severity: SignalSeverity | RiskCategory | undefined) {
  if (!severity) return undefined;
  return severity in RISK_CATEGORY_DISPLAY
    ? RISK_CATEGORY_DISPLAY[severity as RiskCategory]
    : SIGNAL_SEVERITY_DISPLAY[severity as SignalSeverity];
}

function InfraNode({ data, selected }: NodeProps<GraphNodeData>) {
  const Icon = NODE_TYPE_ICON[data.nodeType];
  const severityDisplay = severityDisplayFor(data.severity);

  return (
    <div
      className={cn(
        "min-w-40 rounded-sm border bg-card px-2.5 py-2 transition-all duration-150",
        data.isSubject ? "border-brand/50 ring-2 ring-brand/15" : "border-border",
        selected && "border-brand ring-2 ring-brand/30 shadow-md",
        !selected && "hover:border-foreground/25",
      )}
    >
      <Handle type="target" position={Position.Left} className="!border-border !bg-muted-foreground" />
      <Handle type="source" position={Position.Right} className="!border-border !bg-muted-foreground" />
      <div className="flex items-center gap-2">
        <span
          className={cn(
            "flex size-6 shrink-0 items-center justify-center rounded border",
            data.isSubject ? "border-brand/30 bg-brand/10 text-brand" : "border-border bg-muted text-muted-foreground",
          )}
        >
          <Icon className="size-3.5" aria-hidden />
        </span>
        <div className="min-w-0">
          <p className="truncate font-mono text-xs font-medium text-foreground">{data.label}</p>
          <p className="truncate text-[10.5px] text-muted-foreground">{data.meta ?? NODE_TYPE_LABEL[data.nodeType]}</p>
        </div>
      </div>
      {severityDisplay ? (
        <span
          className={cn(
            "mt-2 inline-flex items-center gap-1 text-[10px] font-medium tracking-wide uppercase",
            severityDisplay.textClassName,
          )}
        >
          <span className={cn("size-1.5 rounded-full", severityDisplay.dotClassName)} />
          {severityDisplay.label}
        </span>
      ) : null}
    </div>
  );
}

const NODE_TYPES = { infraNode: InfraNode };

/** Column position for each node type; subject domain always anchors the leftmost column. */
const TYPE_COLUMN: Record<InfrastructureNodeType, number> = {
  domain: 0,
  registrar: 1,
  tls_certificate: 1,
  nameserver: 1,
  ip: 2,
  asn: 3,
};

function layoutNodes(graph: InfrastructureGraphData): Node<GraphNodeData>[] {
  const columnCounts = new Map<number, number>();
  return graph.nodes.map((node) => {
    const isSiblingDomain = node.type === "domain" && !node.isSubject;
    const column = isSiblingDomain ? 4 : TYPE_COLUMN[node.type];
    const row = columnCounts.get(column) ?? 0;
    columnCounts.set(column, row + 1);

    return {
      id: node.id,
      type: "infraNode",
      position: { x: column * 230, y: row * 98 },
      data: {
        label: node.label,
        meta: node.meta,
        nodeType: node.type,
        isSubject: node.isSubject,
        severity: node.severity,
      },
      draggable: true,
    };
  });
}

/**
 * `selectedNodeId` highlights every edge touching that node (brand-colored,
 * thicker, raised above its siblings) and recedes everything else — the
 * "edge highlighting" + "selected-node emphasis" this milestone's spec
 * asks for. With nothing selected, every edge renders identically.
 */
function buildEdges(graph: InfrastructureGraphData, selectedNodeId: string | null): Edge[] {
  return graph.edges.map((edge) => {
    const isConnected = selectedNodeId !== null && (edge.source === selectedNodeId || edge.target === selectedNodeId);
    const isDimmed = selectedNodeId !== null && !isConnected;

    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      // The backend doesn't always attach an explicit human-readable label to
      // an edge — fall back to a formatted version of the relation type it
      // did return, never an invented relationship (see lib/graph-labels.ts).
      label: edge.label ?? RELATION_LABEL[edge.relation],
      labelStyle: { fontSize: 10, fill: isConnected ? "var(--brand)" : "var(--muted-foreground)" },
      labelBgStyle: { fill: "var(--card)" },
      labelBgPadding: [4, 2] as [number, number],
      labelBgBorderRadius: 3,
      style: {
        stroke: isConnected ? "var(--brand)" : "var(--border)",
        strokeWidth: isConnected ? 2 : 1,
        opacity: isDimmed ? 0.35 : 1,
      },
      zIndex: isConnected ? 1 : 0,
      type: "smoothstep",
    };
  });
}

/** Neighbor count and suspicious-neighbor count for a node, used by the detail panel. */
function nodeRelationships(graph: InfrastructureGraphData, nodeId: string) {
  const neighborIds = new Set<string>();
  for (const edge of graph.edges) {
    if (edge.source === nodeId) neighborIds.add(edge.target);
    else if (edge.target === nodeId) neighborIds.add(edge.source);
  }
  const neighbors = graph.nodes.filter((n) => neighborIds.has(n.id));
  const suspicious = neighbors.filter(
    (n) => n.severity && n.severity !== SignalSeverity.Info && n.severity !== SignalSeverity.Low,
  );
  return { total: neighbors.length, suspicious: suspicious.length };
}

interface NodeDetailPanelProps {
  graph: InfrastructureGraphData;
  nodeId: string;
  onClose: () => void;
}

/** A compact analyst-style detail panel for the currently selected graph node. */
function NodeDetailPanel({ graph, nodeId, onClose }: NodeDetailPanelProps) {
  const node = graph.nodes.find((n) => n.id === nodeId);
  if (!node) return null;
  const Icon = NODE_TYPE_ICON[node.type];
  const severityDisplay = severityDisplayFor(node.severity);
  const { total, suspicious } = nodeRelationships(graph, nodeId);

  return (
    <div className="absolute top-3 right-3 bottom-3 w-64 overflow-hidden rounded-sm border border-border bg-popover shadow-lg">
      <div className="flex items-center justify-between gap-2 border-b border-border px-3.5 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <Icon className="size-3.5 shrink-0 text-brand" aria-hidden />
          <p className="truncate text-xs font-semibold tracking-wide text-foreground uppercase">
            {NODE_TYPE_LABEL[node.type]}
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close node detail"
          className="flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
        >
          <X className="size-3.5" aria-hidden />
        </button>
      </div>
      <dl className="divide-y divide-border px-3.5 text-sm">
        <div className="py-2.5 first:pt-3">
          <dt className="text-[11px] text-muted-foreground uppercase">{NODE_VALUE_LABEL[node.type]}</dt>
          <dd className="mt-0.5 font-mono text-xs break-all text-foreground">{node.label}</dd>
        </div>
        {node.meta ? (
          <div className="py-2.5">
            <dt className="text-[11px] text-muted-foreground uppercase">Context</dt>
            <dd className="mt-0.5 text-foreground">{node.meta}</dd>
          </div>
        ) : null}
        {severityDisplay ? (
          <div className="py-2.5">
            <dt className="text-[11px] text-muted-foreground uppercase">Severity</dt>
            <dd className={cn("mt-0.5 flex items-center gap-1.5 font-medium", severityDisplay.textClassName)}>
              <span className={cn("size-1.5 rounded-full", severityDisplay.dotClassName)} />
              {severityDisplay.label}
            </dd>
          </div>
        ) : null}
        <div className="py-2.5">
          <dt className="text-[11px] text-muted-foreground uppercase">Relationships</dt>
          <dd className="mt-0.5 font-mono text-foreground">{total}</dd>
        </div>
        <div className="py-2.5">
          <dt className="text-[11px] text-muted-foreground uppercase">Suspicious relationships</dt>
          <dd className={cn("mt-0.5 font-mono", suspicious > 0 ? "text-amber-600 dark:text-amber-400" : "text-foreground")}>
            {suspicious}
          </dd>
        </div>
      </dl>
    </div>
  );
}

interface InfrastructureGraphCanvasProps {
  graph: InfrastructureGraphData;
  /** Show zoom/fit controls and enable the node detail panel. Off by default for compact/embedded placements. */
  showControls?: boolean;
  className?: string;
}

/**
 * The raw React Flow canvas, with no Card/heading chrome — reusable
 * anywhere an infrastructure graph needs to be embedded (the investigate
 * results page, the homepage hero preview, ...).
 */
export function InfrastructureGraphCanvas({ graph, showControls = false, className }: InfrastructureGraphCanvasProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const nodes = useMemo(() => layoutNodes(graph), [graph]);
  const edges = useMemo(() => buildEdges(graph, selectedNodeId), [graph, selectedNodeId]);

  const handleNodeClick = useCallback(
    (_: React.MouseEvent, node: Node) => {
      if (showControls) setSelectedNodeId(node.id);
    },
    [showControls],
  );
  const handlePaneClick = useCallback(() => setSelectedNodeId(null), []);

  return (
    <div className={cn("relative h-96 w-full overflow-hidden rounded-sm border border-border bg-muted/25", className)}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={NODE_TYPES}
        fitView
        fitViewOptions={{ padding: 0.3 }}
        proOptions={{ hideAttribution: true }}
        nodesConnectable={false}
        nodesDraggable={showControls}
        edgesFocusable={false}
        zoomOnScroll={showControls}
        panOnDrag={showControls}
        onNodeClick={handleNodeClick}
        onPaneClick={handlePaneClick}
        minZoom={0.5}
        maxZoom={1.5}
      >
        <Background variant={BackgroundVariant.Dots} gap={16} size={1} />
        {showControls ? <Controls showInteractive={false} /> : null}
      </ReactFlow>
      {showControls && selectedNodeId ? (
        <NodeDetailPanel graph={graph} nodeId={selectedNodeId} onClose={() => setSelectedNodeId(null)} />
      ) : null}
    </div>
  );
}

interface InfrastructureGraphProps {
  graph: InfrastructureGraphData;
  /** Canvas height utility class, e.g. "h-96" or "h-[36rem]". */
  canvasHeightClassName?: string;
  className?: string;
}

/**
 * Interactive infrastructure relationship graph — the dominant surface of
 * the investigation workspace. The canvas bleeds to the panel edges under a
 * slim header bar rather than sitting inside standard card padding, so it
 * reads as a dedicated graph workspace rather than one more padded card.
 */
export function InfrastructureGraph({ graph, canvasHeightClassName = "h-96", className }: InfrastructureGraphProps) {
  return (
    <Card size="sm" className={cn("gap-0 p-0", className)}>
      <div className="flex items-start justify-between gap-4 border-b border-border px-5 py-3.5">
        <SectionHeader
          title="Infrastructure graph"
          description="Relationships between this domain and its supporting infrastructure. Click a node for detail."
        />
      </div>
      <InfrastructureGraphCanvas graph={graph} showControls className={cn("rounded-none border-0", canvasHeightClassName)} />
    </Card>
  );
}
