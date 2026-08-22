"use client";

import { useEffect } from "react";
import { ShieldHalf } from "lucide-react";
import { SectionHeader } from "@/components/common/section-header";
import { EmptyState } from "@/components/common/empty-state";
import { FindingCard } from "@/components/investigation/finding-card";
import { EvidenceNavigationTarget } from "@/components/investigation/evidence-list";
import { useRovingList } from "@/hooks/use-roving-list";
import { SEVERITY_ORDER, Finding, InfrastructureGraph } from "@/types/investigation";

/** An external "select and expand this finding" request — the Investigation Command Center's finding search results (see `lib/investigation-search.ts`) are the one producer today. Mirrors `infrastructure-graph.tsx`'s `GraphFocusRequest` exactly: a monotonically increasing `requestId` so the same finding can be re-requested consecutively and still take effect. */
export interface FindingFocusRequest {
  findingId: string;
  requestId: number;
}

interface FindingListProps {
  findings: Finding[];
  graph?: InfrastructureGraph;
  onNavigateToEntity?: (target: EvidenceNavigationTarget) => void;
  focusRequest?: FindingFocusRequest | null;
  /** Called once a `focusRequest` has been applied (or found not to exist), so the caller can clear it and never re-fire. */
  onFocusRequestHandled?: () => void;
}

/**
 * Key Findings — the curated, expandable summary of what the investigation
 * surfaced. J/K move between findings, Home/End jump to the first/last,
 * Enter (native, since the roving element already is the card's own toggle
 * button) or "O" expands/collapses the active one — see `useRovingList`.
 */
export function FindingList({ findings, graph, onNavigateToEntity, focusRequest, onFocusRequestHandled }: FindingListProps) {
  const sorted = [...findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity),
  );

  const roving = useRovingList({
    itemCount: sorted.length,
    onKey: (event) => {
      if (event.key.toLowerCase() === "o") {
        event.preventDefault();
        (event.currentTarget as HTMLButtonElement).click();
        return true;
      }
      return false;
    },
  });

  // Same shape as `infrastructure-graph.tsx`'s `GraphFocusRequest` handling:
  // keyed on `requestId` alone so a re-render that leaves the request
  // unchanged never re-applies it, and always reported back as handled
  // (whether or not the finding was actually found) so a stale request never
  // silently hangs.
  useEffect(() => {
    if (!focusRequest) return;
    const index = sorted.findIndex((f) => f.id === focusRequest.findingId);
    if (index >= 0) roving.focusIndex(index);
    onFocusRequestHandled?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusRequest?.requestId]);

  return (
    // Deliberately not wrapped in a Card: every finding is already its own
    // bordered, severity-accented surface, so an outer card produced a
    // box-inside-a-box with two competing borders and 24px of dead padding
    // around the list. The section header carries the framing instead.
    <section>
      <SectionHeader
        title="Key findings"
        description="The most important, individually-inspectable findings from this investigation."
        icon={<ShieldHalf className="size-4" aria-hidden />}
      />
      <div className="mt-4 space-y-2.5">
        {sorted.length === 0 ? (
          <EmptyState variant="inline" title="No findings" description="The investigation did not surface any findings to review." />
        ) : (
          sorted.map((finding, index) => (
            <FindingCard
              key={finding.id}
              finding={finding}
              defaultExpanded={index === 0}
              graph={graph}
              onNavigateToEntity={onNavigateToEntity}
              isActive={index === roving.activeIndex}
              registerRef={roving.registerItem(index)}
              onKeyDown={(e) => roving.handleKeyDown(e, index)}
              expandSignal={focusRequest?.findingId === finding.id ? focusRequest.requestId : undefined}
            />
          ))
        )}
      </div>
    </section>
  );
}
