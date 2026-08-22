"use client";

import { useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowRight, ChevronLeft, ChevronDown, Minus, Plus } from "lucide-react";
import { Container } from "@/components/layout/container";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/common/empty-state";
import { LoadingState } from "@/components/common/loading-state";
import { InvestigationError } from "@/components/investigation/investigation-error";
import {
  ChangeStatus,
  GraphComparisonMode,
  InfrastructureGraph,
  NODE_TYPE_ICON,
  NODE_TYPE_LABEL,
} from "@/components/investigation/infrastructure-graph";
import { RELATION_LABEL } from "@/lib/graph-labels";
import { formatDateTime, NOT_AVAILABLE } from "@/lib/format";
import { sourceLabel } from "@/lib/evidence-source";
import { cn } from "@/lib/utils";
import { useCompareInvestigations, useInvestigation, useInvestigationsList } from "@/hooks/use-investigation";
import { useRegisterCommands } from "@/hooks/use-command-registry";
import { useRovingList } from "@/hooks/use-roving-list";
import { InvestigationServiceError } from "@/services/investigation-service";
import {
  InfrastructureEdge,
  InfrastructureGraph as InfrastructureGraphData,
  InfrastructureNode,
  InvestigationComparison,
  InvestigationTrackingStatus,
} from "@/types/investigation";

/**
 * Merges the later investigation's graph with whatever the comparison
 * response says was `removed` — the later graph already contains every
 * `new` and `unchanged` entity, so the union of the two is the complete set
 * this comparison ever touched. Never fetches or fabricates a third graph.
 */
function buildComparisonGraph(
  laterGraph: InfrastructureGraphData,
  comparison: InvestigationComparison,
): { graph: InfrastructureGraphData; mode: GraphComparisonMode } {
  const nodesById = new Map<string, InfrastructureNode>(laterGraph.nodes.map((n) => [n.id, n]));
  for (const node of comparison.removedNodes) if (!nodesById.has(node.id)) nodesById.set(node.id, node);

  const edgesById = new Map<string, InfrastructureEdge>(laterGraph.edges.map((e) => [e.id, e]));
  for (const edge of comparison.removedEdges) if (!edgesById.has(edge.id)) edgesById.set(edge.id, edge);

  const addedNodeIds = new Set(comparison.addedNodes.map((n) => n.id));
  const removedNodeIds = new Set(comparison.removedNodes.map((n) => n.id));
  const addedEdgeIds = new Set(comparison.addedEdges.map((e) => e.id));
  const removedEdgeIds = new Set(comparison.removedEdges.map((e) => e.id));

  const nodeStatus = new Map<string, ChangeStatus>();
  for (const id of nodesById.keys()) {
    nodeStatus.set(id, addedNodeIds.has(id) ? "new" : removedNodeIds.has(id) ? "removed" : "unchanged");
  }
  const edgeStatus = new Map<string, ChangeStatus>();
  for (const id of edgesById.keys()) {
    edgeStatus.set(id, addedEdgeIds.has(id) ? "new" : removedEdgeIds.has(id) ? "removed" : "unchanged");
  }

  return {
    graph: { nodes: [...nodesById.values()], edges: [...edgesById.values()] },
    mode: { nodeStatus, edgeStatus },
  };
}

function summaryLine(comparison: InvestigationComparison): string {
  const parts: string[] = [];
  const { addedNodes, removedNodes, addedEdges, removedEdges } = comparison;
  if (addedNodes.length) parts.push(`+ ${addedNodes.length} node${addedNodes.length === 1 ? "" : "s"}`);
  if (removedNodes.length) parts.push(`- ${removedNodes.length} node${removedNodes.length === 1 ? "" : "s"}`);
  if (addedEdges.length) parts.push(`+ ${addedEdges.length} relationship${addedEdges.length === 1 ? "" : "s"}`);
  if (removedEdges.length) parts.push(`- ${removedEdges.length} relationship${removedEdges.length === 1 ? "" : "s"}`);
  return parts.length > 0 ? parts.join(" / ") : "No observed infrastructure changes";
}

/** A single expandable "clickable" item — reveals the real underlying entity/relationship fields, never a fabricated explanation. */
function DisclosureItem({ label, sublabel, children }: { label: string; sublabel?: string; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-b border-border last:border-b-0">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        onKeyDown={(e) => {
          // Escape collapses this item and keeps focus right here — "return
          // from the focused comparison detail to the result context"
          // without leaving the keyboard cursor stranded.
          if (e.key === "Escape" && open) {
            e.preventDefault();
            e.stopPropagation();
            setOpen(false);
          }
        }}
        className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left outline-none transition-colors hover:bg-surface-2/70 focus-visible:bg-surface-2/70 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset"
      >
        <div className="min-w-0">
          <p className="text-technical truncate text-xs text-foreground">{label}</p>
          {sublabel ? <p className="truncate text-[11px] text-muted-foreground">{sublabel}</p> : null}
        </div>
        <ChevronDown className={cn("size-3.5 shrink-0 text-muted-foreground transition-transform", open && "rotate-180")} aria-hidden />
      </button>
      {open ? <div className="bg-surface-2/50 px-3.5 py-2.5 text-xs">{children}</div> : null}
    </div>
  );
}

function NodeChangeList({ nodes, emptyLabel }: { nodes: InfrastructureNode[]; emptyLabel: string }) {
  if (nodes.length === 0) {
    return <p className="px-3.5 py-3 text-xs text-muted-foreground italic">{emptyLabel}</p>;
  }
  return (
    <div>
      {nodes.map((node) => {
        const Icon = NODE_TYPE_ICON[node.type];
        return (
          <DisclosureItem key={node.id} label={node.label} sublabel={NODE_TYPE_LABEL[node.type]}>
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
              <dt className="text-muted-foreground">Type</dt>
              <dd className="flex items-center gap-1.5 text-foreground">
                <Icon className="size-3" aria-hidden /> {NODE_TYPE_LABEL[node.type]}
              </dd>
              <dt className="text-muted-foreground">Source</dt>
              <dd className="text-foreground">{node.evidenceSource ? sourceLabel(node.evidenceSource) : NOT_AVAILABLE}</dd>
              <dt className="text-muted-foreground">First seen</dt>
              <dd className="text-technical text-foreground">{node.firstSeen ? formatDateTime(node.firstSeen) : NOT_AVAILABLE}</dd>
            </dl>
          </DisclosureItem>
        );
      })}
    </div>
  );
}

function EdgeChangeList({ edges, emptyLabel }: { edges: InfrastructureEdge[]; emptyLabel: string }) {
  if (edges.length === 0) {
    return <p className="px-3.5 py-3 text-xs text-muted-foreground italic">{emptyLabel}</p>;
  }
  return (
    <div>
      {edges.map((edge) => (
        <DisclosureItem key={edge.id} label={edge.label ?? RELATION_LABEL[edge.relation]} sublabel={`${edge.source} → ${edge.target}`}>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
            <dt className="text-muted-foreground">Type</dt>
            <dd className="text-technical text-foreground">{edge.relation}</dd>
            <dt className="text-muted-foreground">Source</dt>
            <dd className="text-foreground">{edge.evidenceSource ? sourceLabel(edge.evidenceSource) : NOT_AVAILABLE}</dd>
            <dt className="text-muted-foreground">First observed</dt>
            <dd className="text-technical text-foreground">{edge.firstSeen ? formatDateTime(edge.firstSeen) : NOT_AVAILABLE}</dd>
          </dl>
        </DisclosureItem>
      ))}
    </div>
  );
}

/** Client-side-derived timeline from real, actually-timestamped `addedNodes` only — never a fabricated "removal" event, since no real removal timestamp exists. */
function ComparisonTimeline({ comparison }: { comparison: InvestigationComparison }) {
  const events = useMemo(
    () =>
      [...comparison.addedNodes]
        .filter((n) => n.firstSeen)
        .sort((a, b) => new Date(a.firstSeen as string).getTime() - new Date(b.firstSeen as string).getTime()),
    [comparison.addedNodes],
  );
  if (events.length === 0) return null;

  return (
    <Card size="sm" className="gap-0 p-0">
      <div className="border-b border-border px-5 py-3.5">
        <h2 className="text-section-title text-foreground">Evidence timeline</h2>
        <p className="text-technical mt-1 text-xs text-muted-foreground">
          Newly observed infrastructure with a real observation timestamp, oldest first.
        </p>
      </div>
      <div className="divide-y divide-border">
        {events.map((node) => {
          const Icon = NODE_TYPE_ICON[node.type];
          return (
            <div key={node.id} className="flex items-center gap-3 px-5 py-2.5">
              <span className="text-technical w-40 shrink-0 text-xs text-muted-foreground">{formatDateTime(node.firstSeen)}</span>
              <Icon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
              <span className="text-technical truncate text-xs text-foreground">{node.label}</span>
              <span className="shrink-0 text-[11px] text-muted-foreground">{NODE_TYPE_LABEL[node.type]}</span>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

interface ComparisonResultProps {
  comparison: InvestigationComparison;
}

/** The rendered comparison result — everything below this point describes WHAT changed, never why, never whether it's malicious. */
function ComparisonResult({ comparison }: ComparisonResultProps) {
  const { data: laterInvestigation, isPending } = useInvestigation(comparison.laterInvestigationId);
  const comparisonGraph = useMemo(
    () => (laterInvestigation ? buildComparisonGraph(laterInvestigation.infrastructureGraph, comparison) : null),
    [laterInvestigation, comparison],
  );

  // "1"/"2"/"3"/"4" jump to (and expand nothing, just bring into view) each
  // of the four change-quadrants below, in the same order they're laid out.
  const addedNodesRef = useRef<HTMLDivElement>(null);
  const removedNodesRef = useRef<HTMLDivElement>(null);
  const addedEdgesRef = useRef<HTMLDivElement>(null);
  const removedEdgesRef = useRef<HTMLDivElement>(null);
  const sectionCommands = useMemo(
    () => [
      {
        id: "compare-section-1",
        label: "Jump to New infrastructure",
        group: "Workspace",
        shortcut: "1",
        run: () => addedNodesRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }),
      },
      {
        id: "compare-section-2",
        label: "Jump to Removed infrastructure",
        group: "Workspace",
        shortcut: "2",
        run: () => removedNodesRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }),
      },
      {
        id: "compare-section-3",
        label: "Jump to New relationships",
        group: "Workspace",
        shortcut: "3",
        run: () => addedEdgesRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }),
      },
      {
        id: "compare-section-4",
        label: "Jump to Removed relationships",
        group: "Workspace",
        shortcut: "4",
        run: () => removedEdgesRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }),
      },
    ],
    [],
  );
  useRegisterCommands("comparison-result", sectionCommands);

  return (
    <div className="space-y-5">
      <div className="border-b border-border pb-6">
        <p className="text-eyebrow">Investigation comparison</p>
        <h1 className="text-page-title mt-2 text-foreground">{comparison.targetDomain}</h1>
        <div className="mt-3 grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="rounded-md border border-border bg-surface-2 px-3.5 py-2.5">
            <p className="text-metadata">Earlier</p>
            <p className="text-technical mt-0.5 text-sm text-foreground">{formatDateTime(comparison.earlierSubmittedAt)}</p>
            <p className="text-technical text-[11px] text-muted-foreground">{comparison.earlierInvestigationId}</p>
          </div>
          <div className="rounded-md border border-border bg-surface-2 px-3.5 py-2.5">
            <p className="text-metadata">Later</p>
            <p className="text-technical mt-0.5 text-sm text-foreground">{formatDateTime(comparison.laterSubmittedAt)}</p>
            <p className="text-technical text-[11px] text-muted-foreground">{comparison.laterInvestigationId}</p>
          </div>
        </div>
        <p className="text-technical mt-4 text-sm font-medium text-foreground">{summaryLine(comparison)}</p>
        <p className="mt-1 max-w-xl text-xs text-muted-foreground">
          This shows observed infrastructure differences only. It does not determine whether a change is malicious.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card ref={addedNodesRef} size="sm" className="scroll-mt-4 gap-0 overflow-hidden p-0">
          <div className="flex items-center gap-1.5 border-b border-border px-3.5 py-2.5">
            <Plus className="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden />
            <p className="text-metadata">New infrastructure</p>
          </div>
          <NodeChangeList nodes={comparison.addedNodes} emptyLabel="No new infrastructure observed." />
        </Card>
        <Card ref={removedNodesRef} size="sm" className="scroll-mt-4 gap-0 overflow-hidden p-0">
          <div className="flex items-center gap-1.5 border-b border-border px-3.5 py-2.5">
            <Minus className="size-3.5 text-rose-600 dark:text-rose-400" aria-hidden />
            <p className="text-metadata">Removed infrastructure</p>
          </div>
          <NodeChangeList nodes={comparison.removedNodes} emptyLabel="No infrastructure removed." />
        </Card>
        <Card ref={addedEdgesRef} size="sm" className="scroll-mt-4 gap-0 overflow-hidden p-0">
          <div className="flex items-center gap-1.5 border-b border-border px-3.5 py-2.5">
            <Plus className="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden />
            <p className="text-metadata">New relationships</p>
          </div>
          <EdgeChangeList edges={comparison.addedEdges} emptyLabel="No new relationships observed." />
        </Card>
        <Card ref={removedEdgesRef} size="sm" className="scroll-mt-4 gap-0 overflow-hidden p-0">
          <div className="flex items-center gap-1.5 border-b border-border px-3.5 py-2.5">
            <Minus className="size-3.5 text-rose-600 dark:text-rose-400" aria-hidden />
            <p className="text-metadata">Removed relationships</p>
          </div>
          <EdgeChangeList edges={comparison.removedEdges} emptyLabel="No relationships removed." />
        </Card>
      </div>

      {isPending ? (
        <LoadingState label="Loading comparison graph…" />
      ) : comparisonGraph ? (
        <InfrastructureGraph
          graph={comparisonGraph.graph}
          comparisonMode={comparisonGraph.mode}
          canvasHeightClassName="h-[36rem]"
          heading="Comparison graph"
        />
      ) : null}

      <ComparisonTimeline comparison={comparison} />
    </div>
  );
}

/** Step 2: pick which other investigation of the same target to compare against. */
function ComparisonPicker({ investigationId }: { investigationId: string }) {
  const router = useRouter();
  const { data: investigation, isPending: isLoadingInvestigation } = useInvestigation(investigationId);
  const { data: history, isPending: isLoadingHistory } = useInvestigationsList();

  const candidates = useMemo(() => {
    if (!investigation || !history) return [];
    return history.filter(
      (item) =>
        item.id !== investigationId &&
        item.targetDomain === investigation.domain &&
        // History deliberately includes queued/running/failed records (see
        // the backend's `list_investigations`), but only a *completed* one
        // has a result to diff. Offering the others made the picker show
        // rows that could only ever 404 on selection, since the comparison
        // endpoint resolves both ids through `InvestigationService.get`.
        item.status === InvestigationTrackingStatus.Completed,
    );
  }, [investigation, history, investigationId]);

  // J/K/Home/End move through candidates; Enter confirms the highlighted
  // one — the same "pick from a list" model History/Reports already use.
  const roving = useRovingList({
    itemCount: candidates.length,
    onActivate: (index) => {
      const item = candidates[index];
      if (item) router.push(`/investigate/compare?a=${investigationId}&b=${item.id}`);
    },
  });

  if (isLoadingInvestigation || isLoadingHistory) {
    return <LoadingState label="Loading investigation history…" />;
  }
  if (!investigation) {
    return <InvestigationError variant="not_found" />;
  }

  return (
    <div>
      <p className="text-eyebrow">Investigation comparison</p>
      <h1 className="text-page-title mt-2 text-foreground">{investigation.domain}</h1>
      <p className="mt-1 max-w-lg text-sm text-muted-foreground">
        Choose another investigation of the same target to compare against {investigation.id}.
      </p>

      <Card size="sm" className="mt-6 gap-0 overflow-hidden p-0">
        {candidates.length === 0 ? (
          <div className="px-4 py-6">
            <EmptyState
              variant="inline"
              title="No other investigations of this target"
              description="Investigate this domain again later, then come back to compare the two."
            />
          </div>
        ) : (
          <div className="divide-y divide-border">
            {candidates.map((item, index) => (
              <button
                key={item.id}
                ref={roving.registerItem(index)}
                tabIndex={index === roving.activeIndex ? 0 : -1}
                onKeyDown={(e) => roving.handleKeyDown(e, index)}
                type="button"
                onClick={() => router.push(`/investigate/compare?a=${investigationId}&b=${item.id}`)}
                className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left outline-none transition-colors hover:bg-surface-2/70 focus-visible:bg-surface-2/70 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset"
              >
                <div className="min-w-0">
                  <p className="text-technical truncate text-sm text-foreground">{item.id}</p>
                  <p className="text-xs text-muted-foreground">{formatDateTime(item.createdAt)}</p>
                </div>
                <ArrowRight className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
              </button>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

/**
 * Orchestrates the investigation-comparison workflow — a same-target
 * two-investigation diff, never a general multi-target analytics screen.
 *
 * `?a=<id>` alone shows the picker (step 2 above); `?a=<id>&b=<id>` fetches
 * and renders the comparison. The backend rejects two different-domain ids
 * with `TARGET_MISMATCH` — that's surfaced here verbatim, never swallowed.
 */
export function InvestigationCompareWorkflow() {
  const searchParams = useSearchParams();
  const a = searchParams.get("a");
  const b = searchParams.get("b");

  const { data: comparison, isPending, isError, error } = useCompareInvestigations(a ?? undefined, b ?? undefined);

  if (!a) {
    return (
      <Container className="py-10">
        <InvestigationError variant="not_found" description="No investigation was specified to compare from." />
      </Container>
    );
  }

  return (
    <Container className="py-8">
      <Link
        href={`/investigate?id=${encodeURIComponent(a)}`}
        className="mb-6 inline-flex items-center gap-1 text-sm text-muted-foreground transition-colors hover:text-foreground"
      >
        <ChevronLeft className="size-4" aria-hidden />
        Back to investigation
      </Link>

      {!b ? (
        <ComparisonPicker investigationId={a} />
      ) : isPending ? (
        <LoadingState label="Comparing investigations…" />
      ) : isError ? (
        <InvestigationError
          variant="failed"
          description={
            error instanceof InvestigationServiceError
              ? error.message
              : "Something went wrong while comparing these investigations."
          }
        />
      ) : comparison ? (
        <ComparisonResult comparison={comparison} />
      ) : null}
    </Container>
  );
}
