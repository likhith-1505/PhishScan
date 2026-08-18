"use client";

import Link from "next/link";
import { ChevronLeft, FileText, SearchCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { VerdictBadge } from "@/components/investigation/verdict-badge";
import { RiskScore } from "@/components/investigation/risk-score";
import { ModelStatusBadge } from "@/components/investigation/model-status-badge";
import { formatDateTime, truncateMiddle } from "@/lib/format";
import { InvestigationResult, InvestigationStatus } from "@/types/investigation";

interface InvestigationHeaderProps {
  investigation: InvestigationResult;
  /** Element id of the report section — wired to a "Generate report" quick action in the top context bar. */
  reportSectionId?: string;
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
 * strip, not a card among cards, so it reads as the fixed context the rest
 * of the workspace hangs off rather than one more panel in a stack. Target
 * URL / investigation ID / timestamp / status on the left, the risk-score
 * anchor on the right — asymmetric on purpose.
 */
export function InvestigationHeader({ investigation, reportSectionId }: InvestigationHeaderProps) {
  function scrollToReport() {
    if (reportSectionId) document.getElementById(reportSectionId)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <div className="border-b border-border pb-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          href="/investigate"
          className="inline-flex items-center gap-1 text-sm text-muted-foreground transition-colors hover:text-foreground"
        >
          <ChevronLeft className="size-4" aria-hidden />
          Investigate another URL
        </Link>

        <div className="flex items-center gap-2">
          <Button asChild variant="outline" size="sm" className="gap-1.5">
            <Link href="/investigate">
              <SearchCheck className="size-3.5" aria-hidden />
              New investigation
            </Link>
          </Button>
          {reportSectionId ? (
            <Button size="sm" onClick={scrollToReport} className="gap-1.5">
              <FileText className="size-3.5" aria-hidden />
              Generate report
            </Button>
          ) : null}
        </div>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_auto]">
        <div className="space-y-3.5">
          <p className="text-eyebrow">Investigation</p>
          <div>
            <p className="text-technical text-sm break-all sm:text-base" title={investigation.url}>
              {truncateMiddle(investigation.url, 64)}
            </p>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="text-technical text-xs text-muted-foreground">{investigation.id}</span>
              <span className="text-muted-foreground/40" aria-hidden>
                ·
              </span>
              <span className="text-technical text-xs text-muted-foreground">
                {formatDateTime(investigation.completedAt ?? investigation.submittedAt)}
              </span>
              <span className="text-muted-foreground/40" aria-hidden>
                ·
              </span>
              <span className="text-xs font-medium text-muted-foreground">
                {STATUS_LABEL[investigation.status]}
              </span>
            </div>
          </div>
          <VerdictBadge riskCategory={investigation.riskCategory} classification={investigation.classification} />
          <p className="max-w-2xl text-sm leading-relaxed text-muted-foreground">{investigation.summary}</p>
        </div>

        <div className="lg:w-64 lg:border-l lg:border-border lg:pl-8">
          <RiskScore
            riskScore={investigation.riskScore}
            riskCategory={investigation.riskCategory}
            confidence={investigation.modelConfidence}
            evidenceCoverage={investigation.evidenceCoverage}
          />
          <div className="mt-4">
            <ModelStatusBadge isMock={investigation.isMock} />
          </div>
        </div>
      </div>
    </div>
  );
}
