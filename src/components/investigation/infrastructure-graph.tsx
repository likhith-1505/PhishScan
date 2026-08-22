"use client";

import { memo, useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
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
  Crosshair,
  FileKey,
  Globe,
  Landmark,
  ListFilter,
  Locate,
  Maximize,
  Minus,
  Plus,
  Route,
  Router,
  Server,
  Waypoints,
} from "lucide-react";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ProvenanceTag, provenanceSourceText } from "@/components/investigation/provenance-tag";
import { cn } from "@/lib/utils";
import { FINDING_SEVERITY_DISPLAY, RISK_CATEGORY_DISPLAY, SIGNAL_SEVERITY_DISPLAY } from "@/lib/risk";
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
  EdgeDirection,
  graphSourceCount,
  nodeConnections,
  oneHopNeighbourhood,
  relationshipSources,
  shortestObservedPath,
} from "@/lib/graph-relationships";
import { formatDateTime, NOT_AVAILABLE } from "@/lib/format";
import { sourceLabel } from "@/lib/evidence-source";
import { findingsForNode, evidenceForRelationship } from "@/lib/evidence-view";
import { CopyButton } from "@/components/common/copy-button";
import { StatusBadge } from "@/components/common/status-badge";
import { EvidenceList } from "@/components/investigation/evidence-list";
import { usePreferences } from "@/hooks/use-preferences";
import { useCommandRegistry, useRegisterCommands } from "@/hooks/use-command-registry";
import {
  Finding,
  InfrastructureGraph as InfrastructureGraphData,
  InfrastructureNodeType,
  RiskCategory,
  SignalSeverity,
} from "@/types/investigation";

/** Comparison-mode change status for a node/edge — see investigation-compare.tsx. Purely "what changed", never a claim about maliciousness. */
export type ChangeStatus = "new" | "removed" | "unchanged";

export interface GraphComparisonMode {
  nodeStatus: Map<string, ChangeStatus>;
  edgeStatus: Map<string, ChangeStatus>;
}

const CHANGE_STATUS_LABEL: Record<ChangeStatus, string> = {
  new: "New",
  removed: "Removed",
  unchanged: "Unchanged",
};

export const NODE_TYPE_ICON: Record<InfrastructureNodeType, typeof Globe> = {
  domain: Globe,
  ip: Server,
  asn: Waypoints,
  registrar: Landmark,
  tls_certificate: FileKey,
  nameserver: Router,
};

export const NODE_TYPE_LABEL: Record<InfrastructureNodeType, string> = {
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
  /** Comparison mode only — see `GraphComparisonMode`. */
  changeStatus?: ChangeStatus;
  /** Focus / one-hop mode: visually de-emphasized, never removed from the canvas. */
  dimmed?: boolean;
  /** On the shortest observed path currently highlighted toward the target. */
  onHighlightedPath?: boolean;
  /** Settings → Graph's "Show node labels" — defaults to `true`; see `GraphCanvasInner`. */
  showLabel?: boolean;
  /** The keyboard cursor (J/K/arrows) is on this node, but it hasn't been "activated" (Enter) yet — a lighter, dashed treatment distinct from `selected`, never shown together with it. */
  keyboardFocused?: boolean;
};

function severityDisplayFor(severity: SignalSeverity | RiskCategory | undefined) {
  if (!severity) return undefined;
  return severity in RISK_CATEGORY_DISPLAY
    ? RISK_CATEGORY_DISPLAY[severity as RiskCategory]
    : SIGNAL_SEVERITY_DISPLAY[severity as SignalSeverity];
}

/** Comparison mode's change-status accent — a distinct palette from the severity palette, deliberately: this is "what changed", never "how dangerous". */
const CHANGE_STATUS_CLASS: Record<ChangeStatus, { border: string; text: string; dot: string }> = {
  new: { border: "border-l-emerald-500", text: "text-emerald-600 dark:text-emerald-400", dot: "bg-emerald-500" },
  removed: { border: "border-l-rose-500", text: "text-rose-600 dark:text-rose-400", dot: "bg-rose-500" },
  unchanged: { border: "border-l-transparent", text: "text-muted-foreground", dot: "bg-muted-foreground" },
};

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
  const changeStatus = data.changeStatus && data.changeStatus !== "unchanged" ? data.changeStatus : undefined;

  return (
    <div
      className={cn(
        "group/node relative rounded-lg border bg-surface-1 px-3 py-2.5 [transition:transform_160ms_cubic-bezier(0.22,1,0.36,1),box-shadow_180ms,border-color_180ms,opacity_180ms]",
        // The target always outranks everything else: wider, lit, haloed.
        data.isSubject
          ? "w-56 border-brand/55 shadow-[0_0_0_1px_var(--brand-muted),0_8px_28px_-10px_var(--brand)]"
          : "w-48 border-border elevation-1",
        !data.isSubject && isDomainFamily && "border-brand/25",
        selected && !data.isSubject &&
          "border-brand/70 shadow-[0_0_0_1px_var(--brand-muted),0_8px_24px_-12px_var(--brand)]",
        !selected && !data.isSubject && "hover:-translate-y-px hover:border-border-strong hover:elevation-2",
        data.keyboardFocused && !selected && "outline-2 outline-dashed outline-brand/70 outline-offset-2",
        changeStatus && `border-l-2 ${CHANGE_STATUS_CLASS[changeStatus].border}`,
        changeStatus === "removed" && "border-dashed",
        data.onHighlightedPath && "shadow-[0_0_0_1px_var(--data),0_6px_20px_-10px_var(--data)]",
        data.dimmed && "opacity-25",
      )}
    >
      {/* The subject node's own light source — the strongest hierarchy
          signal on the canvas, and the only node that carries one. */}
      {data.isSubject ? (
        <span
          aria-hidden
          className="pointer-events-none absolute -inset-4 -z-10 rounded-[1.25rem] opacity-70"
          style={{
            background: "radial-gradient(closest-side, var(--brand-muted), transparent 78%)",
          }}
        />
      ) : null}

      <BareHandle type="target" position={TARGET_HANDLE_POSITION} />
      <BareHandle type="source" position={SOURCE_HANDLE_POSITION} />

      <div className="flex items-start justify-between gap-2">
        <span
          className={cn(
            "text-metadata !tracking-[0.16em]",
            data.isSubject && "!text-brand",
            changeStatus && CHANGE_STATUS_CLASS[changeStatus].text,
          )}
        >
          {data.isSubject ? "Target" : changeStatus ? CHANGE_STATUS_LABEL[changeStatus] : NODE_TYPE_LABEL[data.nodeType]}
        </span>
        {severityDisplay ? (
          <span
            aria-label={severityDisplay.label}
            className={cn(
              "mt-0.5 size-1.5 shrink-0 rounded-full",
              severityDisplay.dotClassName,
              // Only a live critical node pulses. Attention is a scarce
              // resource on a canvas of a few dozen nodes.
              data.severity === SignalSeverity.Critical && "pulse-dot",
            )}
          />
        ) : null}
      </div>

      <div className="mt-2 flex items-center gap-2.5">
        <span
          className={cn(
            "flex size-7 shrink-0 items-center justify-center rounded-md border",
            data.isSubject ? "border-brand/35 bg-brand/12" : "border-border bg-surface-2",
            NODE_TYPE_ICON_CLASS[data.nodeType],
          )}
        >
          <Icon className="size-3.5" aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          {data.showLabel === false ? null : (
            <p
              className={cn(
                "truncate font-mono tracking-[-0.01em] text-foreground",
                data.isSubject ? "text-[13px] font-semibold" : "text-[12px] font-medium",
              )}
            >
              {data.label}
            </p>
          )}
          <p className="truncate text-[10.5px] leading-tight text-muted-foreground">
            {data.meta ?? NODE_TYPE_LABEL[data.nodeType]}
          </p>
        </div>
      </div>

      {severityDisplay ? (
        <span
          className={cn(
            "text-metadata mt-2 block !tracking-[0.14em]",
            severityDisplay.textClassName,
          )}
        >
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

/**
 * Positions nodes via dagre — the one function in this file allowed to run
 * layout. Memoized by callers on the graph's structural signature only, so
 * selection/focus/comparison state can never trigger a re-layout; see
 * `GraphCanvasInner`.
 */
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

export type ViewMode = "all" | "focus" | "one-hop";

interface EdgeVisualOptions {
  selectedNodeId: string | null;
  directionFilter: EdgeDirection;
  viewMode: ViewMode;
  oneHopEdgeIds: Set<string>;
  pathEdgeIds: Set<string>;
  changeStatus?: Map<string, ChangeStatus>;
  /** Settings → Graph's "Show relationship provenance" — appends the edge's evidence source to its label, e.g. "Resolves to · DNS". Defaults to `true`. */
  showProvenance?: boolean;
}

/**
 * `selectedNodeId` highlights every edge touching that node (brand-colored,
 * thicker, raised above its siblings) and recedes everything else.
 * Relationship labels are subtle by default and only fully drawn when an
 * edge is connected to the current selection or the graph is small enough
 * that showing every label doesn't create clutter (see spec §7, §20).
 *
 * Never touches node/edge *position* — see `layoutNodes`'s doc comment for
 * why re-layout must stay decoupled from all of this.
 */
function buildEdges(graph: InfrastructureGraphData, options: EdgeVisualOptions): Edge[] {
  const { selectedNodeId, directionFilter, viewMode, oneHopEdgeIds, pathEdgeIds, changeStatus, showProvenance = true } = options;
  const showAllLabels = graph.edges.length <= 10;

  return graph.edges.map((edge) => {
    const touchesSelection = selectedNodeId !== null && (edge.source === selectedNodeId || edge.target === selectedNodeId);
    const matchesDirection =
      !touchesSelection ||
      directionFilter === "both" ||
      (directionFilter === "outgoing" && edge.source === selectedNodeId) ||
      (directionFilter === "incoming" && edge.target === selectedNodeId);
    const isConnected = touchesSelection && matchesDirection;
    const onPath = pathEdgeIds.has(edge.id);

    const status = changeStatus?.get(edge.id);
    const statusColor = status === "new" ? "var(--color-emerald-500)" : status === "removed" ? "var(--color-rose-500)" : undefined;

    let dimmed = selectedNodeId !== null && !isConnected;
    if (!onPath) {
      if (viewMode === "focus") dimmed = !isConnected;
      else if (viewMode === "one-hop") dimmed = !oneHopEdgeIds.has(edge.id);
    } else {
      dimmed = false;
    }

    const showLabel = isConnected || onPath || showAllLabels;
    const strokeColor = onPath ? "var(--data)" : (statusColor ?? (isConnected ? "var(--brand)" : "var(--border)"));

    // The backend doesn't always attach an explicit human-readable label to
    // an edge — fall back to a formatted version of the relation type it
    // did return, never an invented relationship (see lib/graph-labels.ts).
    const relationLabel = edge.label ?? RELATION_LABEL[edge.relation];
    const provenanceSuffix = showProvenance && edge.evidenceSource ? ` · ${sourceLabel(edge.evidenceSource)}` : "";

    // Directional flow: only relationships that are currently *meaningful*
    // (touching the selection, or on the highlighted path to the target)
    // animate. Animating every edge on a dense graph is noise, and it
    // costs a compositor layer per path for no information gain.
    const flowing = (isConnected || onPath) && status !== "removed";

    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: showLabel ? `${relationLabel}${provenanceSuffix}` : undefined,
      labelStyle: {
        fontSize: 10,
        fontFamily: "var(--font-mono)",
        letterSpacing: "0.04em",
        fill: isConnected || onPath ? "var(--brand)" : "var(--muted-foreground)",
      },
      labelBgStyle: { fill: "var(--surface-2)", fillOpacity: 0.92 },
      labelBgPadding: [6, 3] as [number, number],
      labelBgBorderRadius: 6,
      style: {
        stroke: strokeColor,
        strokeWidth: isConnected || onPath ? 1.75 : 1,
        strokeDasharray: status === "removed" ? "4 3" : flowing ? "5 6" : undefined,
        opacity: dimmed ? 0.22 : 1,
        filter: onPath
          ? "drop-shadow(0 0 5px color-mix(in oklch, var(--data) 55%, transparent))"
          : isConnected
            ? "drop-shadow(0 0 4px color-mix(in oklch, var(--brand) 45%, transparent))"
            : undefined,
      },
      className: flowing ? "edge-flow" : undefined,
      markerEnd: {
        type: MarkerType.ArrowClosed,
        width: 13,
        height: 13,
        color: strokeColor,
      },
      zIndex: isConnected || onPath ? 1 : 0,
      type: "smoothstep",
      data: { category: EDGE_CATEGORY[edge.relation] },
    };
  });
}

/**
 * Deterministic keyboard-adjacency helpers — never DOM/render order, always
 * the graph's own edges sorted by their stable id, so the same graph always
 * offers the same "next" node regardless of layout or which node happens to
 * be selected. Kept as plain, pure functions (not hooks) so they're
 * trivially reusable from the container's key handler without their own
 * memoization concerns.
 */
function sortedTouchingEdges(graph: InfrastructureGraphData, nodeId: string) {
  return graph.edges.filter((e) => e.source === nodeId || e.target === nodeId).sort((a, b) => a.id.localeCompare(b.id));
}

/** ArrowRight: the deterministically-first outgoing neighbour. */
function firstOutgoingNeighbor(graph: InfrastructureGraphData, nodeId: string): string | null {
  const candidates = graph.edges.filter((e) => e.source === nodeId).sort((a, b) => a.id.localeCompare(b.id));
  return candidates[0]?.target ?? null;
}

/** ArrowLeft: the deterministically-first incoming neighbour. */
function firstIncomingNeighbor(graph: InfrastructureGraphData, nodeId: string): string | null {
  const candidates = graph.edges.filter((e) => e.target === nodeId).sort((a, b) => a.id.localeCompare(b.id));
  return candidates[0]?.source ?? null;
}

/** ArrowUp/ArrowDown: every neighbour (either direction) in one deterministic, cycling order. */
function allNeighborsSorted(graph: InfrastructureGraphData, nodeId: string): string[] {
  const ids = sortedTouchingEdges(graph, nodeId).map((e) => (e.source === nodeId ? e.target : e.source));
  return [...new Set(ids)];
}

/** "E": the node's own deterministically-first relationship, for jumping from a node to inspecting one of its edges. */
function firstEdgeForNode(graph: InfrastructureGraphData, nodeId: string): string | null {
  return sortedTouchingEdges(graph, nodeId)[0]?.id ?? null;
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
  /** Supplied only when the caller has the investigation's findings on hand (see `InfrastructureGraph`'s own `findings` prop) — enables the "related evidence" section below. Omitted, the panel still renders fully; that section simply doesn't appear. */
  findings?: Finding[];
}

/** A single labeled row — "Not available" (never blank, never a fabricated placeholder) when the field is genuinely absent. */
function InspectorRow({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="py-2.5">
      <dt className="text-[11px] text-muted-foreground uppercase">{label}</dt>
      <dd className={cn("mt-0.5 text-foreground", value === undefined && "text-muted-foreground italic")}>
        {value ?? NOT_AVAILABLE}
      </dd>
    </div>
  );
}

/**
 * The forensic evidence panel for a single relationship — "what exactly
 * connects these two entities". A source → relation → target diagram up
 * top, then Type/Source/First observed/Last observed straight from the
 * edge's real fields, then certificate evidence when the relationship
 * actually carries any. No AI-generated explanation text anywhere here —
 * every value is either a real field or "Not available".
 */
function EdgeDetailPanel({ graph, edgeId, onClose, findings }: EdgeDetailPanelProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  // Opening this panel (by any means — click or keyboard "E") moves focus
  // to it, and re-focuses whenever which edge it's showing changes, so the
  // heading is always what a keyboard/screen-reader user lands on next —
  // never left stranded on whatever was focused before it appeared.
  useEffect(() => {
    panelRef.current?.focus();
  }, [edgeId]);

  const edge = graph.edges.find((e) => e.id === edgeId);
  if (!edge) return null;
  const source = graph.nodes.find((n) => n.id === edge.source);
  const target = graph.nodes.find((n) => n.id === edge.target);
  if (!source || !target) return null;

  // Evidence (§6): Certificate ID / Issuer / SAN count — only ever read
  // from whichever endpoint actually is the certificate node, and only
  // for relationship types where a certificate is genuinely involved.
  const certificateNode = [source, target].find((n) => n.type === "tls_certificate");
  const certificateRelation =
    edge.relation === "presents_cert" || edge.relation === "observed_in_ct" || edge.relation === "shares_san";

  // §5 Evidence Navigation: evidence whose `relationshipId` cites this exact
  // edge (the wire contract's own cross-reference — nothing inferred). Only
  // computed when the caller actually supplied `findings`; the section
  // renders "Not available" rather than disappearing outright, so its
  // absence always reads as "checked, none found" rather than "not looked
  // for".
  const relatedEvidence = findings ? evidenceForRelationship(findings, edge.id) : [];

  return (
    <div
      ref={panelRef}
      tabIndex={-1}
      className="surface-lit elevation-3 absolute top-3 right-3 bottom-3 w-[19rem] overflow-y-auto rounded-xl border border-border-strong bg-popover/95 backdrop-blur-md outline-none"
    >
      <div className="flex items-center justify-between gap-2 border-b border-border px-3.5 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <Waypoints className="size-3.5 shrink-0 text-brand" aria-hidden />
          <p className="truncate text-xs font-semibold tracking-wide text-foreground uppercase">
            Relationship inspector
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close relationship detail"
          className="flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground outline-none transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <X className="size-3.5" aria-hidden />
        </button>
      </div>

      {/* Source -> relation -> target diagram */}
      <div className="border-b border-border bg-surface-2/50 px-3.5 py-3.5">
        <div className="flex items-center gap-1.5">
          <div className="min-w-0 flex-1 rounded-lg border border-border bg-surface-2 px-2.5 py-2">
            <p className="truncate font-mono text-[11px] font-medium text-foreground">{source.label}</p>
            <p className="text-[10px] text-muted-foreground">{NODE_TYPE_LABEL[source.type]}</p>
          </div>
          <Route className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
          <div className="min-w-0 flex-1 rounded-lg border border-border bg-surface-2 px-2.5 py-2">
            <p className="truncate font-mono text-[11px] font-medium text-foreground">{target.label}</p>
            <p className="text-[10px] text-muted-foreground">{NODE_TYPE_LABEL[target.type]}</p>
          </div>
        </div>
        <p className="mt-2 text-center text-xs font-medium text-brand">{edge.label ?? RELATION_LABEL[edge.relation]}</p>
      </div>

      <dl className="divide-y divide-border px-3.5 text-sm">
        <InspectorRow label="Type" value={<span className="text-technical text-xs">{edge.relation}</span>} />
        <InspectorRow
          label="Source"
          value={
            <span className="flex flex-wrap items-center gap-1.5">
              <span>{provenanceSourceText(edge.provenance)}</span>
              <ProvenanceTag provenance={edge.provenance} />
            </span>
          }
        />
        <InspectorRow
          label="First observed"
          value={edge.firstSeen ? <span className="text-technical text-xs">{formatDateTime(edge.firstSeen)}</span> : undefined}
        />
        <InspectorRow
          label="Last observed"
          value={edge.lastSeen ? <span className="text-technical text-xs">{formatDateTime(edge.lastSeen)}</span> : undefined}
        />
      </dl>

      {certificateNode && certificateRelation ? (
        <div className="border-t border-border px-3.5 py-3">
          <p className="text-metadata">Evidence</p>
          <dl className="mt-1.5 space-y-1.5">
            <div className="flex items-baseline justify-between gap-2">
              <dt className="text-[11px] text-muted-foreground">Issuer</dt>
              <dd className="text-technical truncate text-xs text-foreground">{certificateNode.label}</dd>
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <dt className="text-[11px] text-muted-foreground">Certificate ID</dt>
              <dd className="flex min-w-0 items-center gap-1">
                <span className={cn("text-technical truncate text-xs", certificateNode.certificateId ? "text-foreground" : "text-muted-foreground italic")}>
                  {certificateNode.certificateId ?? NOT_AVAILABLE}
                </span>
                {certificateNode.certificateId ? (
                  <CopyButton value={certificateNode.certificateId} label="certificate ID" />
                ) : null}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <dt className="text-[11px] text-muted-foreground">SAN count</dt>
              <dd className={cn("text-technical text-xs", certificateNode.sanCount !== undefined ? "text-foreground" : "text-muted-foreground italic")}>
                {certificateNode.sanCount ?? NOT_AVAILABLE}
              </dd>
            </div>
          </dl>
        </div>
      ) : null}

      {findings ? (
        <div className="border-t border-border px-3.5 py-3">
          <p className="text-metadata">Related evidence</p>
          {relatedEvidence.length > 0 ? (
            <EvidenceList items={relatedEvidence} variant="rows" className="mt-1.5" />
          ) : (
            <p className="mt-1.5 text-xs text-muted-foreground italic">Not available</p>
          )}
        </div>
      ) : null}
    </div>
  );
}

interface NodeDetailPanelProps {
  graph: InfrastructureGraphData;
  nodeId: string;
  onClose: () => void;
}

interface NodeDetailPanelExtraProps {
  hasTarget: boolean;
  viewMode: ViewMode;
  onSetViewMode: (mode: ViewMode) => void;
  directionFilter: EdgeDirection;
  onSetDirectionFilter: (direction: EdgeDirection) => void;
  showPathToTarget: boolean;
  onTogglePathToTarget: () => void;
  pathExists: boolean;
  /** See `EdgeDetailPanelProps.findings` — enables the "related findings" section below. */
  findings?: Finding[];
  /** Switches to Findings and focuses/expands the given finding — see investigate-workflow.tsx's `FindingFocusRequest`. Omitted (no `findings` either) hides the section's jump action, though the section's mere presence already depends on `findings`. */
  onFocusFinding?: (findingId: string) => void;
}

const VIEW_MODE_OPTIONS: { value: ViewMode; label: string }[] = [
  { value: "all", label: "All" },
  { value: "focus", label: "Focus" },
  { value: "one-hop", label: "1-hop" },
];

const DIRECTION_OPTIONS: { value: EdgeDirection; label: string }[] = [
  { value: "both", label: "Both" },
  { value: "incoming", label: "In" },
  { value: "outgoing", label: "Out" },
];

/**
 * The forensic detail panel for the currently selected graph node — value,
 * first/last observed, incoming/outgoing relationships (never a combined
 * count), real evidence sources, and the graph-interaction controls (focus,
 * 1-hop, direction filter, path-to-target) that act on this node.
 */
function NodeDetailPanel({
  graph,
  nodeId,
  onClose,
  hasTarget,
  viewMode,
  onSetViewMode,
  directionFilter,
  onSetDirectionFilter,
  showPathToTarget,
  onTogglePathToTarget,
  pathExists,
  findings,
  onFocusFinding,
}: NodeDetailPanelProps & NodeDetailPanelExtraProps) {
  const { fitView } = useReactFlow();
  const panelRef = useRef<HTMLDivElement>(null);
  // See EdgeDetailPanel's identical comment — focus follows to this panel
  // whenever it opens or the node it's showing changes.
  useEffect(() => {
    panelRef.current?.focus();
  }, [nodeId]);
  const node = graph.nodes.find((n) => n.id === nodeId);
  const { incoming, outgoing } = useMemo(() => nodeConnections(graph, nodeId), [graph, nodeId]);
  const sources = useMemo(() => relationshipSources(graph, nodeId), [graph, nodeId]);
  const { neighborIds, total, suspicious } = useMemo(() => nodeRelationships(graph, nodeId), [graph, nodeId]);
  // §5 Evidence Navigation: findings that cite this exact node as
  // supporting evidence (via the wire contract's own `entityId`), only when
  // the caller supplied `findings` — see `EdgeDetailPanel`'s identical
  // "Not available" framing for the equivalent edge-side section.
  const relatedFindings = useMemo(() => (findings ? findingsForNode(findings, nodeId) : []), [findings, nodeId]);
  if (!node) return null;
  const Icon = NODE_TYPE_ICON[node.type];
  const severityDisplay = severityDisplayFor(node.severity);

  function showConnectedNodes() {
    const ids = [nodeId, ...neighborIds];
    void fitView({ nodes: ids.map((id) => ({ id })), padding: 0.4, duration: 300 });
  }

  return (
    <div
      ref={panelRef}
      tabIndex={-1}
      className="surface-lit elevation-3 absolute top-3 right-3 bottom-3 w-[19rem] overflow-y-auto rounded-xl border border-border-strong bg-popover/95 backdrop-blur-md outline-none"
    >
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
          className="flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground outline-none transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <X className="size-3.5" aria-hidden />
        </button>
      </div>
      <dl className="divide-y divide-border px-3.5 text-sm">
        <div className="py-2.5 first:pt-3">
          <dt className="text-[11px] text-muted-foreground uppercase">Node type</dt>
          <dd className="mt-0.5 text-foreground">{NODE_TYPE_LABEL[node.type]}</dd>
        </div>
        <div className="py-2.5">
          <dt className="text-[11px] text-muted-foreground uppercase">{NODE_VALUE_LABEL[node.type]}</dt>
          <dd className="mt-0.5 flex items-start gap-1">
            <span className="font-mono text-xs break-all text-foreground">{node.label}</span>
            <CopyButton value={node.label} label={NODE_VALUE_LABEL[node.type].toLowerCase()} />
          </dd>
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
          <dt className="text-[11px] text-muted-foreground uppercase">Observation</dt>
          <dd className="mt-0.5 flex flex-wrap items-baseline gap-x-3 gap-y-0.5 text-xs">
            <span className="text-muted-foreground">
              First seen:{" "}
              <span className={cn("text-technical", node.firstSeen ? "text-foreground" : "italic")}>
                {node.firstSeen ? formatDateTime(node.firstSeen) : NOT_AVAILABLE}
              </span>
            </span>
            <span className="text-muted-foreground">
              Last seen:{" "}
              <span className={cn("text-technical", node.lastSeen ? "text-foreground" : "italic")}>
                {node.lastSeen ? formatDateTime(node.lastSeen) : NOT_AVAILABLE}
              </span>
            </span>
          </dd>
        </div>

        <div className="py-2.5">
          <dt className="text-[11px] text-muted-foreground uppercase">Relationships</dt>
          <dd className="mt-0.5 flex items-center gap-3 text-xs">
            <span className="text-foreground">
              Incoming <span className="text-technical font-medium">{incoming.length}</span>
            </span>
            <span className="text-foreground">
              Outgoing <span className="text-technical font-medium">{outgoing.length}</span>
            </span>
          </dd>
        </div>
        <div className="py-2.5">
          <dt className="text-[11px] text-muted-foreground uppercase">Suspicious relationships</dt>
          <dd className={cn("mt-0.5 font-mono", suspicious > 0 ? "text-amber-600 dark:text-amber-400" : "text-foreground")}>
            {suspicious}
          </dd>
        </div>
        <div className="py-2.5">
          <dt className="text-[11px] text-muted-foreground uppercase">Sources</dt>
          <dd className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-foreground">
            <span>{sources.length > 0 ? sources.map((s) => sourceLabel(s)).join(", ") : provenanceSourceText(node.provenance)}</span>
            <ProvenanceTag provenance={node.provenance} />
          </dd>
        </div>
      </dl>

      {findings ? (
        <div className="border-t border-border px-3.5 py-3">
          <p className="text-metadata">Related findings</p>
          {relatedFindings.length > 0 ? (
            <ul className="mt-1.5 space-y-1">
              {relatedFindings.map((finding) => {
                const severity = FINDING_SEVERITY_DISPLAY[finding.severity];
                return (
                  <li key={finding.id}>
                    <button
                      type="button"
                      onClick={() => onFocusFinding?.(finding.id)}
                      disabled={!onFocusFinding}
                      className="flex w-full items-center gap-2 rounded-sm py-1 text-left outline-none transition-colors enabled:hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/50 disabled:cursor-default"
                    >
                      <StatusBadge display={severity} size="sm" />
                      <span className="truncate text-xs text-foreground">{finding.title}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="mt-1.5 text-xs text-muted-foreground italic">Not available</p>
          )}
        </div>
      ) : null}

      <div className="space-y-2.5 border-t border-border px-3.5 py-3">
        {total > 0 ? (
          <button
            type="button"
            onClick={showConnectedNodes}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-brand hover:underline"
          >
            <Locate className="size-3.5" aria-hidden />
            Show connected nodes
          </button>
        ) : null}

        <div>
          <p className="text-metadata mb-1">View</p>
          <div className="inline-flex overflow-hidden rounded-md border border-border">
            {VIEW_MODE_OPTIONS.map((option) => (
              <button
                key={option.value}
                type="button"
                onClick={() => onSetViewMode(option.value)}
                className={cn(
                  "px-2 py-1 text-[11px] font-medium transition-colors",
                  viewMode === option.value ? "bg-brand/15 text-brand" : "text-muted-foreground hover:bg-muted",
                )}
              >
                {option.label}
              </button>
            ))}
          </div>
        </div>

        <div>
          <p className="text-metadata mb-1">Direction</p>
          <div className="inline-flex overflow-hidden rounded-md border border-border">
            {DIRECTION_OPTIONS.map((option) => (
              <button
                key={option.value}
                type="button"
                onClick={() => onSetDirectionFilter(option.value)}
                className={cn(
                  "px-2 py-1 text-[11px] font-medium transition-colors",
                  directionFilter === option.value ? "bg-brand/15 text-brand" : "text-muted-foreground hover:bg-muted",
                )}
              >
                {option.label}
              </button>
            ))}
          </div>
        </div>

        {hasTarget && !node.isSubject ? (
          <button
            type="button"
            onClick={onTogglePathToTarget}
            disabled={!pathExists}
            className={cn(
              "inline-flex items-center gap-1.5 text-xs font-medium transition-colors",
              !pathExists
                ? "cursor-not-allowed text-muted-foreground/50"
                : showPathToTarget
                  ? "text-sky-600 dark:text-sky-400"
                  : "text-brand hover:underline",
            )}
          >
            <Route className="size-3.5" aria-hidden />
            {pathExists ? (showPathToTarget ? "Hide path to target" : "Show path to target") : "No observed path to target"}
          </button>
        ) : null}
      </div>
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
            "transition-surface inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface-2/85 px-2.5 py-1.5 text-xs font-medium text-muted-foreground backdrop-blur-md elevation-1 hover:border-border-strong hover:text-foreground",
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

/**
 * Minimal zoom/fit/reset control cluster — replaces React Flow's default
 * Controls with something that matches the app's own button language.
 * "Target focus" is deliberately distinct from "Fit graph to view": fit
 * view frames whatever is currently visible, while target focus always
 * re-centers on the subject domain node specifically — the useful one after
 * drilling into a certificate/IP/ASN node several hops away.
 */
function GraphControls({ onReset, targetNodeId }: { onReset: () => void; targetNodeId?: string }) {
  const { zoomIn, zoomOut, fitView } = useReactFlow();
  const buttonClass =
    "flex size-6 items-center justify-center rounded-sm text-muted-foreground outline-none transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50";
  return (
    <Panel position="bottom-left" className="surface-lit elevation-2 !m-3 flex gap-0.5 rounded-lg border border-border bg-surface-2/85 p-1 backdrop-blur-md">
      <button type="button" aria-label="Zoom in" title="Zoom in" className={buttonClass} onClick={() => void zoomIn({ duration: 150 })}>
        <Plus className="size-3.5" aria-hidden />
      </button>
      <button type="button" aria-label="Zoom out" title="Zoom out" className={buttonClass} onClick={() => void zoomOut({ duration: 150 })}>
        <Minus className="size-3.5" aria-hidden />
      </button>
      <button
        type="button"
        aria-label="Fit graph to view"
        title="Fit graph to view (F)"
        className={buttonClass}
        onClick={() => void fitView({ padding: 0.25, duration: 200 })}
      >
        <Maximize className="size-3.5" aria-hidden />
      </button>
      {targetNodeId ? (
        <button
          type="button"
          aria-label="Focus target domain"
          title="Focus target domain (T)"
          className={buttonClass}
          onClick={() => void fitView({ nodes: [{ id: targetNodeId }], padding: 0.6, duration: 300, maxZoom: 1.1 })}
        >
          <Crosshair className="size-3.5" aria-hidden />
        </button>
      ) : null}
      <button type="button" aria-label="Reset graph view" title="Reset graph view" className={buttonClass} onClick={onReset}>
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

/** Comparison mode's legend — explicitly labeled CHANGE STATUS so the color coding never reads as a threat/severity signal. */
function ChangeStatusLegend() {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <span className="text-[10px] font-semibold tracking-wide text-muted-foreground uppercase">Change status</span>
      {(["new", "removed", "unchanged"] as const).map((status) => (
        <span key={status} className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
          <span className={cn("size-1.5 rounded-full", CHANGE_STATUS_CLASS[status].dot)} />
          {CHANGE_STATUS_LABEL[status]}
        </span>
      ))}
    </div>
  );
}

/**
 * An external request to select+focus a specific node/edge — how the
 * Evidence & Assessment Center's "View on graph" actions drive the canvas
 * from outside it (see investigate-workflow.tsx). `requestId` is a fresh
 * value on every click, including re-clicking the same entity, so the
 * effect that applies it always fires. A request for an id that doesn't
 * exist in the current graph is silently ignored — never a crash, see
 * `lib/evidence-view.ts`'s `resolveGraphReference` for the pre-flight check
 * callers should already have made before offering the action at all.
 */
export interface GraphFocusRequest {
  kind: "node" | "edge";
  id: string;
  requestId: number;
}

interface InfrastructureGraphCanvasProps {
  graph: InfrastructureGraphData;
  /** Show zoom/fit controls and enable the node detail panel. Off by default for compact/embedded placements. */
  showControls?: boolean;
  className?: string;
  /** Comparison mode: colors nodes/edges by observed change status instead of severity — see investigation-compare.tsx. */
  comparisonMode?: GraphComparisonMode;
  /** An external "select and focus this entity" request — see `GraphFocusRequest`. */
  focusRequest?: GraphFocusRequest | null;
  /** Called once a `focusRequest` has been applied (or found not to exist), so the caller can clear it and never re-fire. */
  onFocusRequestHandled?: () => void;
  /** §5 Evidence Navigation: the investigation's findings, so the node/edge detail panels can surface real "related findings"/"related evidence" — see `NodeDetailPanel`/`EdgeDetailPanel`. Omitted entirely (e.g. the homepage's example graph, the comparison view), those sections simply don't render. */
  findings?: Finding[];
  /** Switches to Findings and focuses/expands a finding by id — see investigate-workflow.tsx's `FindingFocusRequest`. */
  onFocusFinding?: (findingId: string) => void;
}

function GraphCanvasInner({
  graph,
  showControls = false,
  className,
  comparisonMode,
  focusRequest,
  onFocusRequestHandled,
  findings,
  onFocusFinding,
}: InfrastructureGraphCanvasProps) {
  const { preferences } = usePreferences();
  const graphPreferences = preferences.graph;
  // A unique registry scope per mounted canvas instance — two graphs can be
  // on screen at once (e.g. a future side-by-side comparison view), and a
  // shared hardcoded scope id would let one instance's unmount silently
  // delete another's still-live commands from the registry.
  const commandScopeId = useId();
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [hiddenNodeTypes, setHiddenNodeTypes] = useState<Set<InfrastructureNodeType>>(() => new Set());
  const [hiddenEdgeCategories, setHiddenEdgeCategories] = useState<Set<EdgeCategory>>(() => new Set());
  const [viewMode, setViewMode] = useState<ViewMode>(graphPreferences.defaultView);
  const [directionFilter, setDirectionFilter] = useState<EdgeDirection>(graphPreferences.defaultDirection);
  const [showPathToTarget, setShowPathToTarget] = useState(false);
  // The keyboard cursor (J/K/arrows) — distinct from `selectedNodeId`
  // (Enter/click), which actually opens the inspector. See the graph
  // container's `handleGraphKeyDown` below.
  const [keyboardFocusedNodeId, setKeyboardFocusedNodeId] = useState<string | null>(null);
  const neighborCursorRef = useRef(0);
  const graphContainerRef = useRef<HTMLDivElement>(null);
  const { fitView } = useReactFlow();
  const { runIfAvailable } = useCommandRegistry();

  // Defends against malformed backend data (dangling edges, duplicate ids)
  // reaching dagre/React Flow — see lib/graph-layout.ts's sanitizeGraph doc.
  // Re-runs only when the graph's own identity changes.
  const { graph: cleanGraph, droppedNodeCount, droppedEdgeCount } = useMemo(() => sanitizeGraph(graph), [graph]);
  const hasInvalidData = droppedNodeCount > 0 || droppedEdgeCount > 0;
  const signature = useMemo(() => graphSignature(cleanGraph), [cleanGraph]);

  const targetNode = useMemo(() => cleanGraph.nodes.find((n) => n.isSubject), [cleanGraph]);

  // Selecting a new node should never carry over a stale view mode / path
  // toggle from whatever was previously selected. Reset *during render* by
  // comparing against the previous selection — the same pattern
  // investigate-workflow.tsx uses for its active-tab reset — rather than a
  // `useEffect`, which would cause an extra render and trip the
  // set-state-in-effect lint rule.
  const [lastSelectedNodeId, setLastSelectedNodeId] = useState(selectedNodeId);
  if (selectedNodeId !== lastSelectedNodeId) {
    setLastSelectedNodeId(selectedNodeId);
    setViewMode(graphPreferences.defaultView);
    setDirectionFilter(graphPreferences.defaultDirection);
    setShowPathToTarget(false);
  }

  const oneHop = useMemo(
    () => (selectedNodeId ? oneHopNeighbourhood(cleanGraph, selectedNodeId, directionFilter) : null),
    [cleanGraph, selectedNodeId, directionFilter],
  );
  const path = useMemo(
    () => (selectedNodeId && targetNode ? shortestObservedPath(cleanGraph, targetNode.id, selectedNodeId) : null),
    [cleanGraph, selectedNodeId, targetNode],
  );
  const pathNodeIds = useMemo(() => new Set(showPathToTarget ? (path?.nodeIds ?? []) : []), [showPathToTarget, path]);
  const pathEdgeIds = useMemo(() => new Set(showPathToTarget ? (path?.edgeIds ?? []) : []), [showPathToTarget, path]);

  // Applying an external focus request crosses a component boundary (it
  // must call the parent's `onFocusRequestHandled`), so — unlike the
  // render-time "reset on selection change" pattern above, which only ever
  // touches this component's own state — this has to be a real effect. It
  // fires once per distinct `requestId`, selects the requested node/edge if
  // (and only if) it actually exists in the current graph, and always
  // clears itself via `onFocusRequestHandled` so a request never re-fires
  // and a stale reference never silently hangs.
  useEffect(() => {
    if (!focusRequest) return;
    /* eslint-disable react-hooks/set-state-in-effect --
       Not a derived-state case the render-time pattern above could cover:
       this also has to trigger `fitView`, an imperative call against React
       Flow's own instance — genuinely synchronizing with an external
       system, which is exactly what an effect is for. */
    if (focusRequest.kind === "node") {
      const exists = cleanGraph.nodes.some((n) => n.id === focusRequest.id);
      if (exists) {
        setSelectedNodeId(focusRequest.id);
        setSelectedEdgeId(null);
        void fitView({ nodes: [{ id: focusRequest.id }], padding: 0.5, duration: 300 });
      }
    } else {
      const exists = cleanGraph.edges.some((e) => e.id === focusRequest.id);
      if (exists) {
        setSelectedEdgeId(focusRequest.id);
        setSelectedNodeId(null);
      }
    }
    /* eslint-enable react-hooks/set-state-in-effect */
    onFocusRequestHandled?.();
    // Deliberately keyed on `requestId` alone (not the whole `focusRequest`
    // object or `cleanGraph`) — a re-render that leaves the request
    // unchanged must never re-apply it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusRequest?.requestId]);

  // `basePositionedNodes` is the ONLY thing dagre ever computes positions
  // for, and it's memoized on the graph's structural signature alone — see
  // `layoutNodes`'s doc comment. Everything selection/focus/comparison-
  // dependent below only ever overlays `data`, never repositions a node.
  const basePositionedNodes = useMemo(() => layoutNodes(cleanGraph), [signature]); // eslint-disable-line react-hooks/exhaustive-deps
  const allNodes = useMemo(
    () =>
      basePositionedNodes.map((n) => {
        const status = comparisonMode?.nodeStatus.get(n.id);
        const onPath = pathNodeIds.has(n.id);
        let dimmed = false;
        if (!onPath && n.id !== targetNode?.id) {
          if (viewMode === "focus") dimmed = n.id !== selectedNodeId;
          else if (viewMode === "one-hop") dimmed = !(oneHop?.nodeIds.has(n.id) ?? true);
        }
        return {
          ...n,
          data: { ...n.data, changeStatus: status, dimmed, onHighlightedPath: onPath, showLabel: graphPreferences.showNodeLabels },
        };
      }),
    [basePositionedNodes, comparisonMode, viewMode, selectedNodeId, oneHop, pathNodeIds, targetNode, graphPreferences.showNodeLabels],
  );
  const allEdges = useMemo(
    () =>
      buildEdges(cleanGraph, {
        selectedNodeId,
        directionFilter,
        viewMode,
        oneHopEdgeIds: oneHop?.edgeIds ?? new Set(),
        pathEdgeIds,
        changeStatus: comparisonMode?.edgeStatus,
        showProvenance: graphPreferences.showProvenance,
      }),
    [cleanGraph, selectedNodeId, directionFilter, viewMode, oneHop, pathEdgeIds, comparisonMode, graphPreferences.showProvenance],
  );

  const nodes = useMemo(
    () =>
      allNodes
        .filter((n) => !hiddenNodeTypes.has(n.data.nodeType))
        .map((n) => (n.id === keyboardFocusedNodeId ? { ...n, data: { ...n.data, keyboardFocused: true } } : n)),
    [allNodes, hiddenNodeTypes, keyboardFocusedNodeId],
  );
  const visibleNodeIds = useMemo(() => new Set(nodes.map((n) => n.id)), [nodes]);
  // The deterministic J/K traversal order — the graph's own node array
  // (already filtered for hidden types), never React Flow's/the DOM's own
  // rendering order, which isn't guaranteed stable.
  const orderedNodeIds = useMemo(() => nodes.map((n) => n.id), [nodes]);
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

  // A mouse click keeps the keyboard cursor in sync with whatever was just
  // clicked, and returns DOM focus to the canvas itself — so J/K/arrow
  // navigation immediately continues from there without requiring a Tab
  // press first. See the container's `handleGraphKeyDown` below.
  const handleNodeClick = useCallback(
    (_: React.MouseEvent, node: Node) => {
      if (showControls) {
        setSelectedNodeId(node.id);
        setSelectedEdgeId(null);
        setKeyboardFocusedNodeId(node.id);
        neighborCursorRef.current = 0;
        graphContainerRef.current?.focus();
      }
    },
    [showControls],
  );
  const handleEdgeClick = useCallback(
    (_: React.MouseEvent, edge: Edge) => {
      if (showControls) {
        setSelectedEdgeId(edge.id);
        setSelectedNodeId(null);
        graphContainerRef.current?.focus();
      }
    },
    [showControls],
  );
  const handlePaneClick = useCallback(() => {
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
  }, []);

  // Escape closes whichever inspector panel is open — the same dismissal
  // every panel/popover in the product already supports, just not
  // previously wired up for the graph's own node/edge inspector (a plain
  // positioned panel, not a Radix dialog, so it doesn't get this for free).
  // Closing also restores focus to the canvas itself (never left stranded
  // on a now-unmounted close button) with the keyboard cursor still on
  // whichever node was just being inspected, so navigation can continue
  // immediately.
  useEffect(() => {
    if (!showControls || (!selectedNodeId && !selectedEdgeId)) return;
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        if (selectedNodeId) setKeyboardFocusedNodeId(selectedNodeId);
        setSelectedNodeId(null);
        setSelectedEdgeId(null);
        graphContainerRef.current?.focus();
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [showControls, selectedNodeId, selectedEdgeId]);

  // The full keyboard model for the canvas itself — only handled when the
  // event's real target IS the canvas wrapper (not a nested, already-
  // interactive control inside an open inspector panel, e.g. its own
  // View/Direction buttons or "Show connected nodes" link, which keep their
  // own native keyboard behavior instead of being reinterpreted as graph
  // navigation). `stopPropagation` on every branch this handles is
  // deliberate and singular — the one place the graph asserts "graph
  // context takes priority when the graph has focus" over the global
  // shortcut dispatcher's own single-key bindings (e.g. digits also used
  // for workspace-tab jumps) — see `global-shortcuts.tsx`.
  const handleGraphKeyDown = useCallback(
    (event: React.KeyboardEvent<HTMLDivElement>) => {
      if (!showControls || event.target !== event.currentTarget) return;
      // Settings → General → "Keyboard shortcuts" — panning/zooming with
      // the mouse, and Tab reaching the canvas at all, are untouched either
      // way; this only gates the J/K/Enter/E/F/T/1-3/arrow layer.
      if (!preferences.general.keyboardShortcutsEnabled) return;
      // These are unmodified single keys, never a modifier combo (Ctrl+E,
      // Cmd+F, …) — without this guard `event.key.toLowerCase() === "e"`
      // can't tell "E" apart from Ctrl+E, so a focused graph canvas would
      // swallow a browser/OS shortcut instead of letting it through. Same
      // fix as `use-roving-list.ts`'s identical guard.
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      const key = event.key;
      const lower = key.toLowerCase();

      if (lower === "j" || lower === "k") {
        event.preventDefault();
        event.stopPropagation();
        if (orderedNodeIds.length === 0) return;
        const currentId = keyboardFocusedNodeId ?? selectedNodeId;
        const currentIndex = currentId ? orderedNodeIds.indexOf(currentId) : -1;
        const delta = lower === "j" ? 1 : -1;
        const nextIndex = currentIndex === -1 ? 0 : (currentIndex + delta + orderedNodeIds.length) % orderedNodeIds.length;
        neighborCursorRef.current = 0;
        setKeyboardFocusedNodeId(orderedNodeIds[nextIndex]);
        return;
      }

      if (key === "Home" || key === "End") {
        event.preventDefault();
        event.stopPropagation();
        if (orderedNodeIds.length === 0) return;
        neighborCursorRef.current = 0;
        setKeyboardFocusedNodeId(key === "Home" ? orderedNodeIds[0] : orderedNodeIds[orderedNodeIds.length - 1]);
        return;
      }

      if (key === "Enter") {
        event.preventDefault();
        event.stopPropagation();
        const target = keyboardFocusedNodeId ?? orderedNodeIds[0];
        if (target) {
          setSelectedNodeId(target);
          setSelectedEdgeId(null);
        }
        return;
      }

      if (lower === "e") {
        event.preventDefault();
        event.stopPropagation();
        const nodeId = selectedNodeId ?? keyboardFocusedNodeId;
        if (!nodeId) return;
        const edgeId = firstEdgeForNode(cleanGraph, nodeId);
        if (edgeId) {
          setSelectedEdgeId(edgeId);
          setSelectedNodeId(null);
        }
        return;
      }

      if (lower === "f") {
        event.preventDefault();
        event.stopPropagation();
        runIfAvailable("fit-graph");
        return;
      }

      if (lower === "t") {
        event.preventDefault();
        event.stopPropagation();
        runIfAvailable("target-focus");
        return;
      }

      if (key === "1" || key === "2" || key === "3") {
        event.preventDefault();
        event.stopPropagation();
        setViewMode(key === "1" ? "all" : key === "2" ? "focus" : "one-hop");
        return;
      }

      if (key === "ArrowRight" || key === "ArrowLeft") {
        event.preventDefault();
        event.stopPropagation();
        const currentId = keyboardFocusedNodeId ?? selectedNodeId ?? orderedNodeIds[0];
        if (!currentId) return;
        const next =
          key === "ArrowRight" ? firstOutgoingNeighbor(cleanGraph, currentId) : firstIncomingNeighbor(cleanGraph, currentId);
        if (next && visibleNodeIds.has(next)) {
          neighborCursorRef.current = 0;
          setKeyboardFocusedNodeId(next);
        }
        return;
      }

      if (key === "ArrowDown" || key === "ArrowUp") {
        event.preventDefault();
        event.stopPropagation();
        const currentId = keyboardFocusedNodeId ?? selectedNodeId ?? orderedNodeIds[0];
        if (!currentId) return;
        const neighbors = allNeighborsSorted(cleanGraph, currentId).filter((id) => visibleNodeIds.has(id));
        if (neighbors.length === 0) return;
        const delta = key === "ArrowDown" ? 1 : -1;
        neighborCursorRef.current = (neighborCursorRef.current + delta + neighbors.length) % neighbors.length;
        setKeyboardFocusedNodeId(neighbors[neighborCursorRef.current]);
        return;
      }
    },
    [
      showControls,
      preferences.general.keyboardShortcutsEnabled,
      orderedNodeIds,
      keyboardFocusedNodeId,
      selectedNodeId,
      cleanGraph,
      visibleNodeIds,
      runIfAvailable,
    ],
  );
  // "Reset view": restores every node/edge, the default layout (already
  // untouched — see above), default camera, and default filters. Never
  // re-runs backend enrichment; purely local visualization state.
  const handleReset = useCallback(() => {
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setHiddenNodeTypes(new Set());
    setHiddenEdgeCategories(new Set());
    setViewMode(graphPreferences.defaultView);
    setDirectionFilter(graphPreferences.defaultDirection);
    setShowPathToTarget(false);
    void fitView({ padding: isSparse ? 0.6 : 0.25, duration: 200 });
  }, [fitView, isSparse, graphPreferences.defaultView, graphPreferences.defaultDirection]);

  // Command palette / shortcut entries owned by the interactive canvas
  // itself (only ever registered for the real embed — `showControls` —
  // never the compact previews on the homepage or Intelligence page, which
  // don't expose a camera to control). "Focus graph" (switching to the
  // Infrastructure tab in the first place) is registered by
  // `investigate-workflow.tsx`, which is the only place that owns tabs.
  const graphCanvasCommands = useMemo(
    () =>
      showControls
        ? [
            {
              id: "fit-graph",
              label: "Fit graph to view",
              group: "Graph",
              run: () => void fitView({ padding: isSparse ? 0.6 : 0.25, duration: 200 }),
            },
            ...(targetNode
              ? [
                  {
                    id: "target-focus",
                    label: "Focus target domain",
                    group: "Graph",
                    run: () => void fitView({ nodes: [{ id: targetNode.id }], padding: 0.6, duration: 300, maxZoom: 1.1 }),
                  },
                ]
              : []),
          ]
        : [],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [showControls, targetNode, isSparse],
  );
  useRegisterCommands(`graph-canvas:${commandScopeId}`, graphCanvasCommands);

  return (
    <div
      ref={graphContainerRef}
      tabIndex={showControls ? 0 : undefined}
      onKeyDown={handleGraphKeyDown}
      aria-label={showControls ? "Infrastructure graph. Press J or K to move between nodes, Enter to inspect." : undefined}
      role={showControls ? "application" : undefined}
      className={cn(
        "relative h-96 w-full overflow-hidden bg-surface-2/60 outline-none",
        showControls && "focus-visible:ring-2 focus-visible:ring-brand/50 focus-visible:ring-inset",
        className,
      )}
    >
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={NODE_TYPES}
        // Settings → Graph's "Auto-fit graph on open" only applies to the
        // real interactive canvas — a compact, non-interactive preview
        // (the homepage hero, etc.) has no other way to frame itself, so it
        // always fits regardless of the preference.
        fitView={showControls ? graphPreferences.autoFitOnOpen : true}
        fitViewOptions={{ padding: isSparse ? 0.6 : 0.25 }}
        proOptions={{ hideAttribution: true }}
        nodesConnectable={false}
        nodesDraggable={showControls}
        // This file owns the entire keyboard model for the canvas itself
        // (see `handleGraphKeyDown`) — React Flow's own default per-node
        // focus/arrow-key-move behavior would otherwise compete for the
        // same keys and could reposition a node instead of navigating
        // selection, so it's disabled here rather than left to collide.
        nodesFocusable={false}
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
        {showControls ? <GraphControls onReset={handleReset} targetNodeId={targetNode?.id} /> : null}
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

      {hasInvalidData ? (
        <div className="pointer-events-none absolute top-3 left-1/2 -translate-x-1/2">
          <div className="elevation-2 rounded-lg border border-amber-500/40 bg-popover/95 px-3.5 py-2 text-center backdrop-blur-md">
            <p className="text-[11px] font-medium text-amber-600 dark:text-amber-400">Invalid relationship data</p>
            <p className="text-[10px] text-muted-foreground">
              {droppedNodeCount + droppedEdgeCount} malformed entr{droppedNodeCount + droppedEdgeCount === 1 ? "y" : "ies"}{" "}
              were excluded from this view.
            </p>
          </div>
        </div>
      ) : null}

      {showControls && isSparse ? (
        <div className="pointer-events-none absolute inset-x-0 bottom-4 flex justify-center">
          <div className="surface-lit elevation-2 rounded-lg border border-border bg-popover/95 px-4 py-2.5 text-center backdrop-blur-md">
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
        <NodeDetailPanel
          graph={cleanGraph}
          nodeId={selectedNodeId}
          onClose={() => {
            setKeyboardFocusedNodeId(selectedNodeId);
            setSelectedNodeId(null);
            graphContainerRef.current?.focus();
          }}
          hasTarget={Boolean(targetNode)}
          viewMode={viewMode}
          onSetViewMode={setViewMode}
          directionFilter={directionFilter}
          onSetDirectionFilter={setDirectionFilter}
          showPathToTarget={showPathToTarget}
          onTogglePathToTarget={() => setShowPathToTarget((prev) => !prev)}
          pathExists={Boolean(path)}
          findings={findings}
          onFocusFinding={onFocusFinding}
        />
      ) : showControls && selectedEdgeId ? (
        <EdgeDetailPanel
          graph={cleanGraph}
          edgeId={selectedEdgeId}
          onClose={() => {
            setSelectedEdgeId(null);
            graphContainerRef.current?.focus();
          }}
          findings={findings}
        />
      ) : null}

      {showControls ? (
        <div className="pointer-events-none absolute bottom-3 left-1/2 -translate-x-1/2">
          <div className="surface-lit elevation-2 pointer-events-auto rounded-lg border border-border bg-surface-2/85 px-3 py-1.5 backdrop-blur-md">
            {comparisonMode ? <ChangeStatusLegend /> : <GraphLegend presentTypes={presentTypes} />}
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
  /** Comparison mode: colors nodes/edges by observed change status — see investigation-compare.tsx. */
  comparisonMode?: GraphComparisonMode;
  /** Overrides the default heading/hint — used by the comparison page so this doesn't read as a plain "Infrastructure graph". */
  heading?: string;
  /** An external "select and focus this entity" request — see `GraphFocusRequest`. */
  focusRequest?: GraphFocusRequest | null;
  onFocusRequestHandled?: () => void;
  /** See `InfrastructureGraphCanvasProps.findings`. */
  findings?: Finding[];
  onFocusFinding?: (findingId: string) => void;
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
  comparisonMode,
  heading = "Infrastructure graph",
  focusRequest,
  onFocusRequestHandled,
  findings,
  onFocusFinding,
}: InfrastructureGraphProps) {
  const sourceCount = useMemo(() => graphSourceCount(graph), [graph]);
  const metrics = [
    `${graph.nodes.length} node${graph.nodes.length === 1 ? "" : "s"}`,
    `${graph.edges.length} relationship${graph.edges.length === 1 ? "" : "s"}`,
    `${sourceCount} source${sourceCount === 1 ? "" : "s"}`,
  ];
  if (typeof relatedDomainsTotal === "number") metrics.push(`${relatedDomainsTotal} related domains`);
  if (typeof suspiciousNeighborsCount === "number") metrics.push(`${suspiciousNeighborsCount} suspicious neighbours`);

  return (
    <div className={cn("surface-lit elevation-2 overflow-hidden rounded-xl border border-border bg-surface-1", className)}>
      {/* Instrument-panel chrome: title on the left, the graph's real counts
          as discrete metric cells rather than one run-on sentence, and the
          interaction hint reduced to a quiet caption. */}
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 border-b border-border px-5 py-3">
        <div className="flex min-w-0 flex-wrap items-center gap-x-5 gap-y-2">
          <h2 className="text-section-title shrink-0 text-foreground">{heading}</h2>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            {metrics.map((metric) => {
              const [value, ...rest] = metric.split(" ");
              return (
                <span key={metric} className="flex items-baseline gap-1.5">
                  <span className="text-technical text-sm tabular-nums text-foreground">{value}</span>
                  <span className="text-metadata">{rest.join(" ")}</span>
                </span>
              );
            })}
          </div>
        </div>
        <p className="hidden shrink-0 text-[11px] text-muted-foreground sm:block">
          Click a node or relationship for detail
        </p>
      </div>
      <InfrastructureGraphCanvas
        graph={graph}
        showControls
        className={cn(canvasHeightClassName)}
        comparisonMode={comparisonMode}
        focusRequest={focusRequest}
        onFocusRequestHandled={onFocusRequestHandled}
        findings={findings}
        onFocusFinding={onFocusFinding}
      />
    </div>
  );
}
