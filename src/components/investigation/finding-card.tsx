"use client";

import { useEffect, useId, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronDown, ClipboardList, Lightbulb } from "lucide-react";
import { StatusBadge } from "@/components/common/status-badge";
import { Divider } from "@/components/common/divider";
import { EvidenceList, EvidenceNavigationTarget } from "@/components/investigation/evidence-list";
import { AccentEdge, Surface } from "@/components/ui/surface";
import { FINDING_SEVERITY_DISPLAY } from "@/lib/risk";
import { cn } from "@/lib/utils";
import { Finding, InfrastructureGraph, Severity } from "@/types/investigation";

/** Finding severity -> the Surface accent used for its bloom and edge rule. */
const SEVERITY_ACCENT: Record<Severity, "critical" | "high" | "medium" | "low"> = {
  [Severity.Critical]: "critical",
  [Severity.High]: "high",
  [Severity.Medium]: "medium",
  [Severity.Low]: "low",
};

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
    <Surface
      level={1}
      accent={SEVERITY_ACCENT[finding.severity]}
      interactive
      className={cn("overflow-hidden", roving && isActive && "border-brand/50")}
    >
      <AccentEdge accent={SEVERITY_ACCENT[finding.severity]} className="!w-[2px]" />
      <button
        type="button"
        ref={registerRef}
        onClick={() => setExpanded((v) => !v)}
        onKeyDown={onKeyDown}
        aria-expanded={expanded}
        aria-controls={panelId}
        tabIndex={roving ? (isActive ? 0 : -1) : undefined}
        className="flex w-full items-start justify-between gap-4 rounded-[inherit] py-4 pr-4 pl-5 text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/60 focus-visible:ring-inset"
      >
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="text-technical text-[10.5px] tracking-[0.1em] text-muted-foreground">{finding.id}</span>
            <StatusBadge display={severity} size="sm" />
          </div>
          <p className="mt-2 text-[15px] leading-snug font-semibold tracking-[-0.01em] text-foreground">
            {finding.title}
          </p>
          <p className="mt-1.5 text-[13px] leading-relaxed text-muted-foreground">{finding.description}</p>
          <p className="text-metadata mt-3">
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
            className="overflow-hidden bg-surface-0/40"
          >
            <Divider />
            <div className="space-y-4 py-4 pr-4 pl-5">
              <div className="flex gap-2.5">
                <Lightbulb className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" aria-hidden />
                <div>
                  <p className="text-metadata">Why it matters</p>
                  <p className="mt-1 text-sm text-foreground">{finding.whyItMatters}</p>
                </div>
              </div>
              <div className="flex gap-2.5">
                <ClipboardList className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" aria-hidden />
                <div>
                  <p className="text-metadata">Recommendation</p>
                  <p className="mt-1 text-sm text-foreground">{finding.recommendation}</p>
                </div>
              </div>
              <div>
                <p className="text-metadata">Supporting evidence</p>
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
    </Surface>
  );
}
