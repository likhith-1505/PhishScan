"use client";

import Link from "next/link";
import { ChevronLeft, FileText, GitCompareArrows } from "lucide-react";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/common/copy-button";
import { VerdictBadge } from "@/components/investigation/verdict-badge";
import { RiskGauge } from "@/components/investigation/risk-gauge";
import { ConfidenceMeter } from "@/components/investigation/confidence-meter";
import { ModelStatusBadge } from "@/components/investigation/model-status-badge";
import { EnrichmentProvenanceBadge } from "@/components/investigation/enrichment-provenance-badge";
import { QuickActionsMenu } from "@/components/investigation/investigation-quick-actions";
import { DEMO_INVESTIGATION_ID } from "@/mocks/demo-investigation";
import { formatDateTime, truncateMiddle } from "@/lib/format";
import { InvestigationResult, InvestigationStatus } from "@/types/investigation";

interface InvestigationHeaderProps {
  investigation: InvestigationResult;
  /** Switches the workspace to its Report tab — see investigate-workflow.tsx. */
  onGenerateReport?: () => void;
  /** Starts a brand-new investigation against the same target URL — a new id, never overwrites this one. */
  onReinvestigate?: () => void;
  /** Opens the comparison workflow for this investigation — see investigation-compare.tsx. */
  onCompare?: () => void;
  /** Switches to Infrastructure and focuses the subject domain node, when the graph has one. */
  onFocusTargetInGraph?: () => void;
}

const STATUS_LABEL: Record<InvestigationStatus, string> = {
  [InvestigationStatus.Idle]: "Idle",
  [InvestigationStatus.Pending]: "Pending",
  [InvestigationStatus.InProgress]: "In progress",
  [InvestigationStatus.Completed]: "Completed",
  [InvestigationStatus.Failed]: "Failed",
};

/**
 * The top of the investigation workspace — a flush header strip, not a card
 * among cards, so it reads as the fixed context the tab bar and its content
 * hang off. Identity (target URL, id, status, verdict, summary) runs down
 * the left; the radial risk gauge and its two supporting meters anchor the
 * right. Deliberately asymmetric: the gauge is the screen's visual anchor
 * and the target is its headline.
 */
export function InvestigationHeader({
  investigation,
  onGenerateReport,
  onReinvestigate,
  onCompare,
  onFocusTargetInGraph,
}: InvestigationHeaderProps) {
  const isDemo = investigation.id === DEMO_INVESTIGATION_ID;
  return (
    <div className="relative">
      {/* Utility row — one primary action. Everything else that used to sit
          here as an equal-weight button is still reachable: the back link
          and the shell's New Investigation, and Quick actions. */}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <Link
          href="/investigate"
          className="-mx-1.5 inline-flex items-center gap-1 rounded-md px-1.5 py-1 text-[13px] text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/60"
        >
          <ChevronLeft className="size-3.5" aria-hidden />
          Investigate another URL
        </Link>

        <div className="flex flex-wrap items-center gap-1.5">
          <QuickActionsMenu
            investigation={investigation}
            onReinvestigate={onReinvestigate}
            onGenerateReport={onGenerateReport}
            onCompare={onCompare}
            onFocusTargetInGraph={onFocusTargetInGraph}
          />
          {onCompare ? (
            <Button variant="ghost" size="sm" onClick={onCompare} className="gap-1.5">
              <GitCompareArrows className="size-3.5" aria-hidden />
              Compare
            </Button>
          ) : null}
          {onGenerateReport ? (
            <Button size="sm" onClick={onGenerateReport} className="gap-1.5">
              <FileText className="size-3.5" aria-hidden />
              Generate report
            </Button>
          ) : null}
        </div>
      </div>

      {/* Identity + verdict. The gauge is the visual anchor; the target is
          the headline; everything else is compact telemetry. */}
      <div className="mt-5 grid grid-cols-1 items-center gap-x-10 gap-y-7 lg:grid-cols-[minmax(0,1fr)_auto]">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
            <span className="text-eyebrow">Target</span>
            <span className="text-muted-foreground/30" aria-hidden>/</span>
            <span className="text-technical text-[11px] text-muted-foreground">{investigation.id}</span>
            <CopyButton value={investigation.id} label="investigation ID" />
            <span className="text-metadata rounded-md border border-border bg-surface-2/60 px-1.5 py-0.5">
              {STATUS_LABEL[investigation.status]}
            </span>
            {isDemo ? (
              <span className="text-metadata rounded-md border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 !text-amber-600 dark:!text-amber-400">
                Demo data
              </span>
            ) : null}
          </div>

          <p className="mt-3 flex items-start gap-2">
            <span
              className="font-mono text-lg leading-tight font-medium tracking-[-0.02em] break-all text-foreground sm:text-2xl"
              title={investigation.url}
            >
              {truncateMiddle(investigation.url, 72)}
            </span>
            <CopyButton value={investigation.url} label="target URL" className="mt-1.5" />
          </p>

          <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-2">
            <VerdictBadge riskCategory={investigation.riskCategory} classification={investigation.classification} />
            <span className="text-technical text-[11px] text-muted-foreground">
              Analyzed {formatDateTime(investigation.completedAt ?? investigation.submittedAt)}
            </span>
            <ModelStatusBadge isMock={investigation.isMock} />
            <EnrichmentProvenanceBadge provenance={investigation.enrichmentProvenance} />
          </div>

          <p className="mt-4 max-w-2xl text-sm leading-relaxed text-muted-foreground">{investigation.summary}</p>
        </div>

        <div className="flex items-center gap-6 py-1 lg:flex-col lg:items-end lg:gap-5">
          <RiskGauge score={investigation.riskScore} category={investigation.riskCategory} />
          <div className="min-w-0 flex-1 space-y-2.5 lg:w-[13rem] lg:flex-none">
            <ConfidenceMeter label="Confidence" value={investigation.modelConfidence} />
            <ConfidenceMeter label="Evidence coverage" value={investigation.evidenceCoverage} />
          </div>
        </div>
      </div>
    </div>
  );
}
