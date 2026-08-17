import Link from "next/link";
import { ChevronLeft } from "lucide-react";
import { Card } from "@/components/ui/card";
import { VerdictBadge } from "@/components/investigation/verdict-badge";
import { RiskScore } from "@/components/investigation/risk-score";
import { ModelStatusBadge } from "@/components/investigation/model-status-badge";
import { formatDateTime, truncateMiddle } from "@/lib/format";
import { InvestigationResult } from "@/types/investigation";

interface InvestigationHeaderProps {
  investigation: InvestigationResult;
}

/**
 * The top of a result: target URL and verdict on the left, the risk-score
 * anchor on the right. Asymmetric on purpose — this is the center of the
 * page, everything below is supporting detail, never the other way round.
 */
export function InvestigationHeader({ investigation }: InvestigationHeaderProps) {
  return (
    <Card className="p-6">
      <Link
        href="/investigate"
        className="inline-flex items-center gap-1 text-sm text-muted-foreground transition-colors hover:text-foreground"
      >
        <ChevronLeft className="size-4" aria-hidden />
        Investigate another URL
      </Link>

      <div className="mt-5 grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_auto]">
        <div className="space-y-3.5">
          <div>
            <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Target</p>
            <p className="font-mono text-sm text-foreground sm:text-base" title={investigation.url}>
              {truncateMiddle(investigation.url, 64)}
            </p>
            <p className="mt-1 font-mono text-xs text-muted-foreground">
              {investigation.id} · {formatDateTime(investigation.completedAt ?? investigation.submittedAt)}
            </p>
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
    </Card>
  );
}
