"use client";

import { memo, useCallback, useMemo, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Edge,
  Handle,
  MarkerType,
  Node,
  NodeProps,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
} from "reactflow";
import "reactflow/dist/style.css";
import {
  X,
  FileKey,
  Globe,
  Landmark,
  ListFilter,
  Locate,
  Maximize,
  Minus,
  Plus,
  Router,
  Server,
  Waypoints,
} from "lucide-react";
import { Card } from "@/components/ui/card";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";
import { RISK_CATEGORY_DISPLAY, SIGNAL_SEVERITY_DISPLAY } from "@/lib/risk";
import { RELATION_LABEL } from "@/lib/graph-labels";
import {
  EDGE_CATEGORY,
  EDGE_CATEGORY_LABEL,
  EdgeCategory,
  SOURCE_HANDLE_POSITION,
  TARGET_HANDLE_POSITION,
  computeDagreLayout,
  graphSignature,
  sanitizeGraph,
} from "@/lib/graph-layout";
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

/**
 * Subtle per-type icon accent — a hue, not a filled color, so six node
 * types never compete with the five-color threat-severity palette
 * (lib/risk.ts). Domain intentionally shares the system accent (brand):
 * it's both the graph's root and what "selected" already means elsewhere
 * in the product, so the two readings reinforce each other rather than
 * clash.
 */
const NODE_TYPE_ICON_CLASS: Record<InfrastructureNodeType, string> = {
  domain: "text-brand",
  ip: "text-slate-500 dark:text-slate-400",
  asn: "text-muted-foreground",
  tls_certificate: "text-cyan-600 dark:text-cyan-400",
  nameserver: "text-muted-foreground",
  registrar: "text-muted-foreground",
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

/**
 * The premium custom node card — never React Flow's default box. The
 * subject domain gets the strongest treatment (TARGET eyebrow, brand
 * border+halo, larger type); every other domain node reads as the same
 * family at lower emphasis; infrastructure nodes stay neutral with a
 * small type-colored icon. Memoized — with a graph of a few dozen nodes,
 * re-rendering every card on every selection change is wasted work.
 */
const InfraNode = memo(function InfraNode({ data, selected }: NodeProps<GraphNodeData>) {
  const Icon = NODE_TYPE_ICON[data.nodeType];
  const severityDisplay = severityDisplayFor(data.severity);
  const isDomainFamily = data.nodeType === "domain";

  return (
    <div
      className={cn(
        "rounded-sm border bg-card px-2.5 py-2 transition-[border-color,box-shadow] duration-150",
        data.isSubject ? "w-52 border-brand/60 ring-2 ring-brand/20" : "w-44 border-border",
        !data.isSubject && isDomainFamily && "border-brand/25",
        selected && !data.isSubject && "border-brand ring-2 ring-brand/30",
        !selected && !data.isSubject && "hover:border-foreground/25",
      )}
    >
      <BareHandle type="target" position={TARGET_HANDLE_POSITION} />
      <BareHandle type="source" position={SOURCE_HANDLE_POSITION} />

      {data.isSubject ? (
        <p className="mb-1 text-[9.5px] font-semibold tracking-[0.16em] text-brand uppercase">Target</p>
      ) : null}

      <div className="flex items-center gap-2">
        <span
          className={cn(
            "flex size-6 shrink-0 items-center justify-center rounded border bg-muted",
            data.isSubject ? "border-brand/30 bg-brand/10" : "border-border",
            NODE_TYPE_ICON_CLASS[data.nodeType],
          )}
        >
          <Icon className="size-3.5" aria-hidden />
        </span>
        <div className="min-w-0">
          <p className={cn("truncate font-mono text-foreground", data.isSubject ? "text-[13px] font-semibold" : "text-xs font-medium")}>
            {data.label}
          </p>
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
});

/** A handle stripped of React Flow's default visible dot — connection points that don't visually compete with the card design. */
function BareHandle({ type, position }: { type: "source" | "target"; position: Position }) {
  return <Handle type={type} position={position} className="!h-2 !w-2 !border-0 !bg-transparent" />;
}

const NODE_TYPES = { infraNode: InfraNode };

function layoutNodes(graph: InfrastructureGraphData): Node<GraphNodeData>[] {
  const positions = computeDagreLayout(
    graph.nodes.map((n) => ({ id: n.id, hasSeverity: Boolean(n.severity) })),
    graph.edges,
  );

  return graph.nodes.map((node) => ({
    id: node.id,
    type: "infraNode",
    position: positions.get(node.id) ?? { x: 0, y: 0 },
    data: {
      label: node.label,
      meta: node.meta,
      nodeType: node.type,
      isSubject: node.isSubject,
      severity: node.severity,
    },
    draggable: true,
  }));
}

/**
 * `selectedNodeId` highlights every edge touching that node (brand-colored,
 * thicker, raised above its siblings) and recedes everything else.
 * Relationship labels are subtle by default and only fully drawn when an
 * edge is connected to the current selection or the graph is small enough
 * that showing every label doesn't create clutter (see spec §7, §20).
 */
function buildEdges(graph: InfrastructureGraphData, selectedNodeId: string | null): Edge[] {
  const showAllLabels = graph.edges.length <= 10;

  return graph.edges.map((edge) => {
    const isConnected = selectedNodeId !== null && (edge.source === selectedNodeId || edge.target === selectedNodeId);
    const isDimmed = selectedNodeId !== null && !isConnected;
    const showLabel = isConnected || showAllLabels;

    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      // The backend doesn't always attach an explicit human-readable label to
      // an edge — fall back to a formatted version of the relation type it
      // did return, never an invented relationship (see lib/graph-labels.ts).
      label: showLabel ? (edge.label ?? RELATION_LABEL[edge.relation]) : undefined,
      labelStyle: { fontSize: 10, fill: isConnected ? "var(--brand)" : "var(--muted-foreground)" },
      labelBgStyle: { fill: "var(--card)" },
      labelBgPadding: [4, 2] as [number, number],
      labelBgBorderRadius: 3,
      style: {
        stroke: isConnected ? "var(--brand)" : "var(--border)",
        strokeWidth: isConnected ? 2 : 1,
        opacity: isDimmed ? 0.3 : 1,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        width: 14,
        height: 14,
        color: isConnected ? "var(--brand)" : "var(--border)",
      },
      zIndex: isConnected ? 1 : 0,
      type: "smoothstep",
      data: { category: EDGE_CATEGORY[edge.relation] },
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
  return { neighborIds, total: neighbors.length, suspicious: suspicious.length };
}

interface EdgeDetailPanelProps {
  graph: InfrastructureGraphData;
  edgeId: string;
  onClose: () => void;
}

/**
 * "Why are these two things connected?" — source, relationship, and target,
 * built only from fields the edge actually carries. The wire contract has
 * no per-edge timestamp or source-provider field today (only nodes and the
 * investigation as a whole carry those) — rather than inventing one, this
 * says so plainly instead of rendering a permanent, unpopulatable
 * "Not available" row.
 */
function EdgeDetailPanel({ graph, edgeId, onClose }: EdgeDetailPanelProps) {
  const edge = graph.edges.find((e) => e.id === edgeId);
  if (!edge) return null;
  const source = graph.nodes.find((n) => n.id === edge.source);
  const target = graph.nodes.find((n) => n.id === edge.target);
  if (!source || !target) return null;

  return (
    <div className="absolute top-3 right-3 bottom-3 w-64 overflow-hidden rounded-sm border border-border bg-popover shadow-lg">
      <div className="flex items-center justify-between gap-2 border-b border-border px-3.5 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <Waypoints className="size-3.5 shrink-0 text-brand" aria-hidden />
          <p className="truncate text-xs font-semibold tracking-wide text-foreground uppercase">Relationship</p>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close relationship detail"
          className="flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
        >
          <X className="size-3.5" aria-hidden />
        </button>
      </div>
      <dl className="divide-y divide-border px-3.5 text-sm">
        <div className="py-2.5 first:pt-3">
          <dt className="text-[11px] text-muted-foreground uppercase">Source</dt>
          <dd className="mt-0.5 font-mono text-xs break-all text-foreground">{source.label}</dd>
          <dd className="text-[11px] text-muted-foreground">{NODE_TYPE_LABEL[source.type]}</dd>
        </div>
        <div className="py-2.5">
          <dt className="text-[11px] text-muted-foreground uppercase">Relationship</dt>
          <dd className="mt-0.5 font-medium text-brand">{edge.label ?? RELATION_LABEL[edge.relation]}</dd>
          <dd className="text-technical text-[11px] text-muted-foreground">{edge.relation}</dd>
        </div>
        <div className="py-2.5">
          <dt className="text-[11px] text-muted-foreground uppercase">Target</dt>
          <dd className="mt-0.5 font-mono text-xs break-all text-foreground">{target.label}</dd>
          <dd className="text-[11px] text-muted-foreground">{NODE_TYPE_LABEL[target.type]}</dd>
        </div>
      </dl>
      <p className="border-t border-border px-3.5 py-3 text-[11px] leading-relaxed text-muted-foreground">
        Per-relationship evidence source and observation timestamp aren&rsquo;t available at the relationship level —
        see the connected nodes&rsquo; own detail panels for what backs them.
      </p>
    </div>
  );
}

interface NodeDetailPanelProps {
  graph: InfrastructureGraphData;
  nodeId: string;
  onClose: () => void;
}

/** A compact analyst-style detail panel for the currently selected graph node. */
function NodeDetailPanel({ graph, nodeId, onClose }: NodeDetailPanelProps) {
  const { fitView } = useReactFlow();
  const node = graph.nodes.find((n) => n.id === nodeId);
  const { neighborIds, total, suspicious } = useMemo(() => nodeRelationships(graph, nodeId), [graph, nodeId]);
  if (!node) return null;
  const Icon = NODE_TYPE_ICON[node.type];
  const severityDisplay = severityDisplayFor(node.severity);

  function showConnectedNodes() {
    const ids = [nodeId, ...neighborIds];
    void fitView({ nodes: ids.map((id) => ({ id })), padding: 0.4, duration: 300 });
  }

  return (
    <div className="absolute top-3 right-3 bottom-3 w-64 overflow-hidden rounded-sm border border-border bg-popover shadow-lg">
      <div className="flex items-center justify-between gap-2 border-b border-border px-3.5 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <Icon className={cn("size-3.5 shrink-0", NODE_TYPE_ICON_CLASS[node.type])} aria-hidden />
          <p className="truncate text-xs font-semibold tracking-wide text-foreground uppercase">
            {node.isSubject ? "Target domain" : NODE_TYPE_LABEL[node.type]}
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
      {total > 0 ? (
        <div className="border-t border-border px-3.5 py-3">
          <button
            type="button"
            onClick={showConnectedNodes}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-brand hover:underline"
          >
            <Locate className="size-3.5" aria-hidden />
            Show connected nodes
          </button>
        </div>
      ) : null}
    </div>
  );
}

const NODE_TYPE_FILTER_OPTIONS: InfrastructureNodeType[] = [
  "domain",
  "ip",
  "asn",
  "tls_certificate",
  "nameserver",
  "registrar",
];
const EDGE_CATEGORY_FILTER_OPTIONS: EdgeCategory[] = ["dns", "network", "certificate", "registration"];

interface GraphFiltersProps {
  hiddenNodeTypes: Set<InfrastructureNodeType>;
  hiddenEdgeCategories: Set<EdgeCategory>;
  onToggleNodeType: (type: InfrastructureNodeType) => void;
  onToggleEdgeCategory: (category: EdgeCategory) => void;
}

/** Compact node-type / relationship-category filters — visual only, never touches backend state. */
function GraphFilters({ hiddenNodeTypes, hiddenEdgeCategories, onToggleNodeType, onToggleEdgeCategory }: GraphFiltersProps) {
  const activeFilterCount = hiddenNodeTypes.size + hiddenEdgeCategories.size;
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          className={cn(
            "inline-flex items-center gap-1.5 rounded-sm border border-border bg-card px-2 py-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground",
            activeFilterCount > 0 && "border-brand/40 text-brand",
          )}
        >
          <ListFilter className="size-3.5" aria-hidden />
          Filters
          {activeFilterCount > 0 ? <span className="text-technical text-[10px]">{activeFilterCount}</span> : null}
        </button>
      </PopoverTrigger>
      <PopoverContent align="start">
        <p className="text-metadata">Node types</p>
        <div className="mt-2 space-y-1.5">
          {NODE_TYPE_FILTER_OPTIONS.map((type) => (
            <label key={type} className="flex items-center gap-2 text-sm text-foreground">
              <input
                type="checkbox"
                checked={!hiddenNodeTypes.has(type)}
                onChange={() => onToggleNodeType(type)}
                className="size-3.5 accent-[var(--brand)]"
              />
              {NODE_TYPE_LABEL[type]}
            </label>
          ))}
        </div>
        <p className="text-metadata mt-4">Relationships</p>
        <div className="mt-2 space-y-1.5">
          {EDGE_CATEGORY_FILTER_OPTIONS.map((category) => (
            <label key={category} className="flex items-center gap-2 text-sm text-foreground">
              <input
                type="checkbox"
                checked={!hiddenEdgeCategories.has(category)}
                onChange={() => onToggleEdgeCategory(category)}
                className="size-3.5 accent-[var(--brand)]"
              />
              {EDGE_CATEGORY_LABEL[category]}
            </label>
          ))}
        </div>
      </PopoverContent>
    </Popover>
  );
}

/** Minimal zoom/fit/reset control cluster — replaces React Flow's default Controls with something that matches the app's own button language. */
function GraphControls({ onReset }: { onReset: () => void }) {
  const { zoomIn, zoomOut, fitView } = useReactFlow();
  const buttonClass =
    "flex size-6 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground";
  return (
    <Panel position="bottom-left" className="!m-3 flex gap-0.5 rounded-sm border border-border bg-card p-0.5 shadow-sm">
      <button type="button" aria-label="Zoom in" className={buttonClass} onClick={() => void zoomIn({ duration: 150 })}>
        <Plus className="size-3.5" aria-hidden />
      </button>
      <button type="button" aria-label="Zoom out" className={buttonClass} onClick={() => void zoomOut({ duration: 150 })}>
        <Minus className="size-3.5" aria-hidden />
      </button>
      <button
        type="button"
        aria-label="Fit graph to view"
        className={buttonClass}
        onClick={() => void fitView({ padding: 0.25, duration: 200 })}
      >
        <Maximize className="size-3.5" aria-hidden />
      </button>
      <button type="button" aria-label="Reset graph view" className={buttonClass} onClick={onReset}>
        <Locate className="size-3.5" aria-hidden />
      </button>
    </Panel>
  );
}

const NODE_TYPE_LEGEND: { type: InfrastructureNodeType; label: string }[] = [
  { type: "domain", label: "Domain" },
  { type: "ip", label: "IP" },
  { type: "asn", label: "ASN" },
  { type: "tls_certificate", label: "Certificate" },
  { type: "nameserver", label: "Nameserver" },
  { type: "registrar", label: "Registrar" },
];

function GraphLegend({ presentTypes }: { presentTypes: Set<InfrastructureNodeType> }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {NODE_TYPE_LEGEND.filter((entry) => presentTypes.has(entry.type)).map(({ type, label }) => {
        const Icon = NODE_TYPE_ICON[type];
        return (
          <span key={type} className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
            <Icon className={cn("size-3", NODE_TYPE_ICON_CLASS[type])} aria-hidden />
            {label}
          </span>
        );
      })}
    </div>
  );
}

interface InfrastructureGraphCanvasProps {
  graph: InfrastructureGraphData;
  /** Show zoom/fit controls and enable the node detail panel. Off by default for compact/embedded placements. */
  showControls?: boolean;
  className?: string;
}

function GraphCanvasInner({ graph, showControls = false, className }: InfrastructureGraphCanvasProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [hiddenNodeTypes, setHiddenNodeTypes] = useState<Set<InfrastructureNodeType>>(() => new Set());
  const [hiddenEdgeCategories, setHiddenEdgeCategories] = useState<Set<EdgeCategory>>(() => new Set());
  const { fitView } = useReactFlow();

  // Defends against malformed backend data (dangling edges, duplicate ids)
  // reaching dagre/React Flow — see lib/graph-layout.ts's sanitizeGraph doc.
  // Re-runs only when the graph's own identity changes.
  const cleanGraph = useMemo(() => sanitizeGraph(graph), [graph]);
  const signature = useMemo(() => graphSignature(cleanGraph), [cleanGraph]);

  const allNodes = useMemo(() => layoutNodes(cleanGraph), [signature]); // eslint-disable-line react-hooks/exhaustive-deps
  const allEdges = useMemo(() => buildEdges(cleanGraph, selectedNodeId), [cleanGraph, selectedNodeId]);

  const nodes = useMemo(
    () => allNodes.filter((n) => !hiddenNodeTypes.has(n.data.nodeType)),
    [allNodes, hiddenNodeTypes],
  );
  const visibleNodeIds = useMemo(() => new Set(nodes.map((n) => n.id)), [nodes]);
  const edges = useMemo(
    () =>
      allEdges.filter((e) => {
        const category = (e.data as { category: EdgeCategory }).category;
        if (hiddenEdgeCategories.has(category)) return false;
        return visibleNodeIds.has(e.source) && visibleNodeIds.has(e.target);
      }),
    [allEdges, hiddenEdgeCategories, visibleNodeIds],
  );

  const presentTypes = useMemo(() => new Set(cleanGraph.nodes.map((n) => n.type)), [cleanGraph]);
  const isSparse = cleanGraph.nodes.length <= 2;

  const toggleNodeType = useCallback((type: InfrastructureNodeType) => {
    setHiddenNodeTypes((prev) => {
      const next = new Set(prev);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return next;
    });
  }, []);
  const toggleEdgeCategory = useCallback((category: EdgeCategory) => {
    setHiddenEdgeCategories((prev) => {
      const next = new Set(prev);
      if (next.has(category)) next.delete(category);
      else next.add(category);
      return next;
    });
  }, []);

  const handleNodeClick = useCallback(
    (_: React.MouseEvent, node: Node) => {
      if (showControls) {
        setSelectedNodeId(node.id);
        setSelectedEdgeId(null);
      }
    },
    [showControls],
  );
  const handleEdgeClick = useCallback(
    (_: React.MouseEvent, edge: Edge) => {
      if (showControls) {
        setSelectedEdgeId(edge.id);
        setSelectedNodeId(null);
      }
    },
    [showControls],
  );
  const handlePaneClick = useCallback(() => {
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
  }, []);
  const handleReset = useCallback(() => {
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setHiddenNodeTypes(new Set());
    setHiddenEdgeCategories(new Set());
    void fitView({ padding: isSparse ? 0.6 : 0.25, duration: 200 });
  }, [fitView, isSparse]);

  return (
    <div className={cn("relative h-96 w-full overflow-hidden bg-muted/25", className)}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={NODE_TYPES}
        fitView
        fitViewOptions={{ padding: isSparse ? 0.6 : 0.25 }}
        proOptions={{ hideAttribution: true }}
        nodesConnectable={false}
        nodesDraggable={showControls}
        edgesFocusable={showControls}
        zoomOnScroll={showControls}
        panOnDrag={showControls}
        onNodeClick={handleNodeClick}
        onEdgeClick={handleEdgeClick}
        onPaneClick={handlePaneClick}
        minZoom={0.4}
        maxZoom={1.5}
      >
        <Background variant={BackgroundVariant.Dots} gap={18} size={1} className="opacity-60" />
        {showControls ? <GraphControls onReset={handleReset} /> : null}
        {showControls ? (
          <Panel position="top-left" className="!m-3">
            <GraphFilters
              hiddenNodeTypes={hiddenNodeTypes}
              hiddenEdgeCategories={hiddenEdgeCategories}
              onToggleNodeType={toggleNodeType}
              onToggleEdgeCategory={toggleEdgeCategory}
            />
          </Panel>
        ) : null}
      </ReactFlow>

      {showControls && isSparse ? (
        <div className="pointer-events-none absolute inset-x-0 bottom-4 flex justify-center">
          <div className="rounded-sm border border-border bg-popover px-3.5 py-2 text-center shadow-sm">
            <p className="text-[11px] font-semibold tracking-wide text-amber-600 uppercase dark:text-amber-400">
              Limited graph context
            </p>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {cleanGraph.nodes.length} node{cleanGraph.nodes.length === 1 ? "" : "s"} ·{" "}
              {cleanGraph.edges.length} relationship{cleanGraph.edges.length === 1 ? "" : "s"} — only limited
              infrastructure evidence was available for this target.
            </p>
          </div>
        </div>
      ) : null}

      {showControls && selectedNodeId && visibleNodeIds.has(selectedNodeId) ? (
        <NodeDetailPanel graph={cleanGraph} nodeId={selectedNodeId} onClose={() => setSelectedNodeId(null)} />
      ) : showControls && selectedEdgeId ? (
        <EdgeDetailPanel graph={cleanGraph} edgeId={selectedEdgeId} onClose={() => setSelectedEdgeId(null)} />
      ) : null}

      {showControls ? (
        <div className="pointer-events-none absolute bottom-3 left-1/2 -translate-x-1/2">
          <div className="pointer-events-auto rounded-sm border border-border bg-card/90 px-2.5 py-1 backdrop-blur-sm">
            <GraphLegend presentTypes={presentTypes} />
          </div>
        </div>
      ) : null}
    </div>
  );
}

/**
 * The raw React Flow canvas, with no Card/heading chrome — reusable
 * anywhere an infrastructure graph needs to be embedded (the investigate
 * results page, the homepage hero preview, the Intelligence page). Wrapped
 * in its own `ReactFlowProvider` so the custom controls/detail panel can use
 * `useReactFlow()` regardless of where this component is mounted.
 */
export function InfrastructureGraphCanvas(props: InfrastructureGraphCanvasProps) {
  return (
    <ReactFlowProvider>
      <GraphCanvasInner {...props} />
    </ReactFlowProvider>
  );
}

interface InfrastructureGraphProps {
  graph: InfrastructureGraphData;
  /** Canvas height utility class, e.g. "h-96" or "h-[36rem]". */
  canvasHeightClassName?: string;
  className?: string;
  relatedDomainsTotal?: number;
  suspiciousNeighborsCount?: number;
}

/**
 * Interactive infrastructure relationship graph — the dominant surface of
 * the investigation workspace. The canvas bleeds to the panel edges under a
 * slim header bar rather than sitting inside standard card padding, so it
 * reads as a dedicated graph workspace rather than one more padded card.
 */
export function InfrastructureGraph({
  graph,
  canvasHeightClassName = "h-96",
  className,
  relatedDomainsTotal,
  suspiciousNeighborsCount,
}: InfrastructureGraphProps) {
  const metrics = [
    `${graph.nodes.length} node${graph.nodes.length === 1 ? "" : "s"}`,
    `${graph.edges.length} relationship${graph.edges.length === 1 ? "" : "s"}`,
  ];
  if (typeof relatedDomainsTotal === "number") metrics.push(`${relatedDomainsTotal} related domains`);
  if (typeof suspiciousNeighborsCount === "number") metrics.push(`${suspiciousNeighborsCount} suspicious neighbours`);

  return (
    <Card size="sm" className={cn("gap-0 p-0", className)}>
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 border-b border-border px-5 py-3.5">
        <div>
          <h2 className="text-section-title text-foreground">Infrastructure graph</h2>
          <p className="text-technical mt-1 text-xs text-muted-foreground">{metrics.join(" · ")}</p>
        </div>
        <p className="max-w-xs text-right text-xs text-muted-foreground">Click a node for detail.</p>
      </div>
      <InfrastructureGraphCanvas graph={graph} showControls className={cn(canvasHeightClassName)} />
    </Card>
  );
}
