"use client";

import { useEffect, useId, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronDown, ClipboardList, Lightbulb } from "lucide-react";
import { StatusBadge } from "@/components/common/status-badge";
import { Divider } from "@/components/common/divider";
import { EvidenceList, EvidenceNavigationTarget } from "@/components/investigation/evidence-list";
import { FINDING_SEVERITY_DISPLAY } from "@/lib/risk";
import { cn } from "@/lib/utils";
import { Finding, InfrastructureGraph } from "@/types/investigation";

interface FindingCardProps {
  finding: Finding;
  defaultExpanded?: boolean;
  /** Supplied when the caller wants each evidence item's "View on graph" action — see evidence-list.tsx. */
  graph?: InfrastructureGraph;
  onNavigateToEntity?: (target: EvidenceNavigationTarget) => void;
  /** Roving-tabindex wiring from `useRovingList` — only passed by `FindingList`'s J/K/Home/End navigation; every other caller (Overview's teaser, the homepage's example investigation) renders a plain, independently-focusable card. */
  isActive?: boolean;
  registerRef?: (el: HTMLButtonElement | null) => void;
  onKeyDown?: (event: React.KeyboardEvent) => void;
  /** Bumped (to a new number) only for the finding the Investigation Command Center's search just navigated to — see `FindingList`'s `FindingFocusRequest`. Forces this card open even if the analyst had collapsed it; `undefined` (every other card, always) never touches `expanded`. */
  expandSignal?: number;
}

/** A single expandable finding: id, severity, summary, and — when expanded — rationale, recommendation, and evidence. */
export function FindingCard({
  finding,
  defaultExpanded = false,
  graph,
  onNavigateToEntity,
  isActive,
  registerRef,
  onKeyDown,
  expandSignal,
}: FindingCardProps) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const appliedSignalRef = useRef<number | undefined>(undefined);
  useEffect(() => {
    if (expandSignal === undefined || expandSignal === appliedSignalRef.current) return;
    appliedSignalRef.current = expandSignal;
    setExpanded(true);
  }, [expandSignal]);
  const panelId = useId();
  const evidenceCount = finding.evidence.length;
  const severity = FINDING_SEVERITY_DISPLAY[finding.severity];
  const roving = registerRef !== undefined;

  return (
    <div className={cn("relative overflow-hidden rounded-md border transition-colors", roving && isActive ? "border-brand/50" : "border-border")}>
      <span aria-hidden className={cn("absolute inset-y-0 left-0 w-[3px]", severity.dotClassName)} />
      <button
        type="button"
        ref={registerRef}
        onClick={() => setExpanded((v) => !v)}
        onKeyDown={onKeyDown}
        aria-expanded={expanded}
        aria-controls={panelId}
        tabIndex={roving ? (isActive ? 0 : -1) : undefined}
        className="flex w-full items-start justify-between gap-4 py-3.5 pr-4 pl-5 text-left outline-none transition-colors hover:bg-muted/40 focus-visible:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset"
      >
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[11px] tracking-wide text-muted-foreground">{finding.id}</span>
            <StatusBadge display={severity} size="sm" />
          </div>
          <p className="text-sm font-semibold text-foreground">{finding.title}</p>
          <p className="text-sm text-muted-foreground">{finding.description}</p>
          <p className="text-xs text-muted-foreground">
            Evidence · {evidenceCount} observation{evidenceCount === 1 ? "" : "s"}
          </p>
        </div>
        <ChevronDown
          className={cn(
            "mt-1 size-4 shrink-0 text-muted-foreground transition-transform duration-200",
            expanded && "rotate-180",
          )}
          aria-hidden
        />
      </button>

      <AnimatePresence initial={false}>
        {expanded ? (
          <motion.div
            id={panelId}
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.2, ease: "easeOut" }}
            className="overflow-hidden bg-muted/25"
          >
            <Divider />
            <div className="space-y-4 py-4 pr-4 pl-5">
              <div className="flex gap-2.5">
                <Lightbulb className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
                <div>
                  <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Why it matters</p>
                  <p className="mt-1 text-sm text-foreground">{finding.whyItMatters}</p>
                </div>
              </div>
              <div className="flex gap-2.5">
                <ClipboardList className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
                <div>
                  <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Recommendation</p>
                  <p className="mt-1 text-sm text-foreground">{finding.recommendation}</p>
                </div>
              </div>
              <div>
                <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Supporting evidence</p>
                <EvidenceList
                  items={finding.evidence}
                  variant="rows"
                  className="mt-2"
                  graph={graph}
                  onNavigateToEntity={onNavigateToEntity}
                />
              </div>
            </div>
          </motion.div>
        ) : null}
      </AnimatePresence>
    </div>
  );
}
