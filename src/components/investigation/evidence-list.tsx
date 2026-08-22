import { GitBranch, Radio, Waypoints } from "lucide-react";
import { cn } from "@/lib/utils";
import { formatDateTime } from "@/lib/format";
import { sourceLabel, isDerivedSource } from "@/lib/evidence-source";
import { resolveGraphReference } from "@/lib/evidence-view";
import { CopyButton } from "@/components/common/copy-button";
import { Evidence, InfrastructureGraph } from "@/types/investigation";

export interface EvidenceNavigationTarget {
  kind: "node" | "edge";
  id: string;
}

interface EvidenceListProps {
  items: Evidence[];
  /** "rows" (label/value pairs, dense) or "grid" (compact cards, scannable). */
  variant?: "rows" | "grid";
  className?: string;
  /**
   * The current investigation's graph — supplied only when callers want
   * "View on graph" navigation. Without it, evidence still renders fully;
   * the graph reference is simply not offered as an action.
   */
  graph?: InfrastructureGraph;
  onNavigateToEntity?: (target: EvidenceNavigationTarget) => void;
  /**
   * Roving-tabindex wiring for the "rows" variant only — supplied by
   * `EvidenceExplorer` (via `useRovingList`) so J/K/Home/End/C move through
   * every evidence row across every finding group as one continuous list.
   * Every other caller (a finding's own "Supporting evidence") renders
   * plain, non-interactive rows.
   */
  getItemProps?: (index: number) => {
    isActive: boolean;
    registerRef: (el: HTMLDivElement | null) => void;
    onKeyDown: (event: React.KeyboardEvent) => void;
  };
}

/** §18: a small, deliberately quiet tag — never competes visually with severity styling. */
function ProvenanceTag({ item }: { item: Evidence }) {
  if (!item.source) return null;
  const derived = isDerivedSource(item.source);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 text-[10px] font-medium tracking-wide uppercase",
        derived ? "text-violet-600 dark:text-violet-400" : "text-muted-foreground",
      )}
    >
      {derived ? <GitBranch className="size-2.5" aria-hidden /> : <Radio className="size-2.5" aria-hidden />}
      {derived ? "Derived" : "Observed"} · {sourceLabel(item.source)}
    </span>
  );
}

/** §7/§27: the one place "View on graph" gets rendered — resolves against the real current graph, degrades to a plain "not found" note rather than a dead link. */
function GraphReferenceAction({
  item,
  graph,
  onNavigateToEntity,
}: {
  item: Evidence;
  graph?: InfrastructureGraph;
  onNavigateToEntity?: (target: EvidenceNavigationTarget) => void;
}) {
  if (!graph || !onNavigateToEntity) return null;
  const reference = resolveGraphReference(item, graph);
  if (!reference) return null;

  if (!reference.found) {
    return <span className="text-[11px] text-muted-foreground italic">Referenced entity not found in this graph</span>;
  }

  return (
    <button
      type="button"
      onClick={() => onNavigateToEntity({ kind: reference.kind, id: reference.id })}
      className="inline-flex items-center gap-1 rounded-sm text-[11px] font-medium text-brand outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50"
    >
      <Waypoints className="size-3 shrink-0" aria-hidden />
      View on graph
    </button>
  );
}

/**
 * Renders observed facts — plain data points, deliberately free of severity
 * styling, so evidence reads as "what we observed" rather than "what we
 * concluded". Reused for both the top-level Observed Evidence section and
 * the evidence attached to an individual finding. The "rows" variant is
 * evidence's forensic form: source, observed/derived, timestamp, and a
 * graph-navigation action where one genuinely applies.
 */
export function EvidenceList({ items, variant = "grid", className, graph, onNavigateToEntity, getItemProps }: EvidenceListProps) {
  if (variant === "rows") {
    return (
      <dl className={cn("divide-y divide-border", className)}>
        {items.map((item, index) => {
          const rovingProps = getItemProps?.(index);
          return (
            <div
              key={item.id ?? `${item.type}-${index}`}
              ref={rovingProps?.registerRef}
              tabIndex={rovingProps ? (rovingProps.isActive ? 0 : -1) : undefined}
              onKeyDown={rovingProps?.onKeyDown}
              className={cn(
                "space-y-1.5 rounded-sm py-2.5 outline-none first:pt-0 last:pb-0",
                rovingProps && "px-2 focus-visible:bg-surface-2/70 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset",
              )}
            >
              <div className="flex items-center justify-between gap-4">
                <dt className="text-sm text-muted-foreground">{item.label}</dt>
                <dd className="flex min-w-0 items-center gap-1 font-mono text-sm text-foreground">
                  <span className="truncate">{item.value}</span>
                  <CopyButton value={item.value} label={item.label.toLowerCase()} />
                </dd>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  <ProvenanceTag item={item} />
                  {item.observedAt ? (
                    <span className="text-technical text-[11px] text-muted-foreground">{formatDateTime(item.observedAt)}</span>
                  ) : null}
                </div>
                <GraphReferenceAction item={item} graph={graph} onNavigateToEntity={onNavigateToEntity} />
              </div>
            </div>
          );
        })}
      </dl>
    );
  }

  return (
    <div className={cn("grid grid-cols-2 gap-3 sm:grid-cols-4", className)}>
      {items.map((item, index) => (
        <div key={item.id ?? `${item.type}-${index}`} className="rounded-md border border-border px-3 py-2.5">
          <p className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">{item.label}</p>
          <div className="mt-0.5 flex min-w-0 items-center gap-1">
            <p className="truncate text-sm font-medium text-foreground" title={item.value}>
              {item.value}
            </p>
            <CopyButton value={item.value} label={item.label.toLowerCase()} />
          </div>
          {item.source ? <p className="mt-0.5 text-[11px] text-muted-foreground">{sourceLabel(item.source)}</p> : null}
        </div>
      ))}
    </div>
  );
}
