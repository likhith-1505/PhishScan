"use client";

import Link from "next/link";
import { ChevronLeft, FileText, GitCompareArrows } from "lucide-react";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/common/copy-button";
import { VerdictBadge } from "@/components/investigation/verdict-badge";
import { RiskScore } from "@/components/investigation/risk-score";
import { ModelStatusBadge } from "@/components/investigation/model-status-badge";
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
 * The top of the investigation workspace — deliberately a flush header
 * strip, not a card among cards, so it reads as the fixed context the tab
 * bar and its content hang off, rather than one more panel in a stack.
 * Target URL / investigation ID / timestamp / status on the left, the
 * risk-score anchor on the right — asymmetric on purpose.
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
    <div className="border-b border-border pb-5">
      {/* Utility row. One primary action only — "Generate report" is the
          single thing this screen wants you to do next. Everything else
          that used to sit here as an equal-weight outline button
          (New investigation, Re-investigate) is still available: from the
          back link and the global header, and from Quick actions
          respectively. Five identical buttons communicated no hierarchy. */}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <Link
          href="/investigate"
          className="-mx-1 inline-flex items-center gap-1 rounded-sm px-1 text-sm text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <ChevronLeft className="size-4" aria-hidden />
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
            <Button variant="ghost" size="sm" onClick={onCompare} className="gap-1.5 text-muted-foreground hover:text-foreground">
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

      <div className="mt-4 grid grid-cols-1 gap-x-8 gap-y-5 lg:grid-cols-[minmax(0,1fr)_16rem]">
        <div className="min-w-0">
          {/* Identity line: id, provenance badges, status — all the "which
              record am I looking at" metadata on one compact row instead of
              three stacked blocks. */}
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="text-eyebrow">Investigation</span>
            <span className="text-technical text-[11px] tracking-wide text-muted-foreground">{investigation.id}</span>
            <CopyButton value={investigation.id} label="investigation ID" />
            <span className="text-muted-foreground/40" aria-hidden>·</span>
            <span className="text-metadata normal-case">{STATUS_LABEL[investigation.status]}</span>
            {isDemo ? (
              <span className="rounded-sm border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold tracking-[0.14em] text-amber-700 uppercase dark:text-amber-400">
                Demo data
              </span>
            ) : null}
          </div>

          {/* The target is the headline of this screen — it gets the largest
              type in the block, not the risk score's supporting metadata. */}
          <p className="mt-2.5 flex items-start gap-1.5">
            <span
              className="font-mono text-base leading-snug font-medium break-all text-foreground sm:text-lg"
              title={investigation.url}
            >
              {truncateMiddle(investigation.url, 72)}
            </span>
            <CopyButton value={investigation.url} label="target URL" className="mt-1" />
          </p>

          <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">
            <VerdictBadge riskCategory={investigation.riskCategory} classification={investigation.classification} />
            <span className="text-technical text-xs text-muted-foreground">
              Analyzed {formatDateTime(investigation.completedAt ?? investigation.submittedAt)}
            </span>
            <ModelStatusBadge isMock={investigation.isMock} />
          </div>

          <p className="mt-3 max-w-2xl text-sm leading-relaxed text-muted-foreground">{investigation.summary}</p>
        </div>

        <div className="lg:border-l lg:border-border lg:pl-8">
          <RiskScore
            riskScore={investigation.riskScore}
            riskCategory={investigation.riskCategory}
            confidence={investigation.modelConfidence}
            evidenceCoverage={investigation.evidenceCoverage}
          />
        </div>
      </div>
    </div>
  );
}
