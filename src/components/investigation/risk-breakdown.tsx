import { AlertTriangle } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { evidenceCounts } from "@/lib/evidence-view";
import { FINDING_SEVERITY_DISPLAY } from "@/lib/risk";
import { cn } from "@/lib/utils";
import { InvestigationResult, Severity, SEVERITY_ORDER } from "@/types/investigation";

interface RiskBreakdownProps {
  investigation: InvestigationResult;
}

/**
 * A deterministic tally of the structured evidence behind this
 * investigation's verdict — findings by severity, evidence by source.
 *
 * The heading is "Risk factors" only when at least one finding is Medium or
 * worse. When every finding is Low — the clean-domain case, whose one
 * finding is the absence observation "No Corroborating Findings" — an
 * absence is not a risk factor, so the card is titled "Checks summary".
 *
 * IMPORTANT: this is explicitly NOT the future ML fusion model's per-model
 * contribution breakdown — that model isn't implemented yet (see
 * `InvestigationDiagnostics.modelLatencyStatus`, always `"not_deployed"`
 * today). Nothing here is a probability, a weight, or an invented
 * "contribution %"; every number is a plain count over this investigation's
 * real `findings`/evidence, computed with the same `evidenceCounts` helper
 * `AssessmentTab`'s own evidence-count card already uses.
 */
export function RiskBreakdown({ investigation }: RiskBreakdownProps) {
  const severityCounts = SEVERITY_ORDER.map((severity) => ({
    severity,
    count: investigation.findings.filter((f) => f.severity === severity).length,
  })).filter((s) => s.count > 0);
  const counts = evidenceCounts(investigation);
  const hasRiskFactor = investigation.findings.some((f) => f.severity !== Severity.Low);

  return (
    <Card className="p-6">
      <SectionHeader
        title={hasRiskFactor ? "Risk factors" : "Checks summary"}
        description={
          hasRiskFactor
            ? "Evidence-derived risk factors behind this verdict — a count, not a model contribution breakdown."
            : "A count of the findings and evidence behind this verdict — no finding raised an adverse signal."
        }
        icon={<AlertTriangle className="size-4" aria-hidden />}
      />
      <div className="mt-4 grid grid-cols-1 gap-x-8 gap-y-5 sm:grid-cols-2">
        <div>
          <p className="text-metadata">Findings by severity</p>
          {severityCounts.length === 0 ? (
            <p className="mt-1.5 text-xs text-muted-foreground italic">No findings surfaced.</p>
          ) : (
            <dl className="mt-1.5 space-y-1">
              {severityCounts.map(({ severity, count }) => {
                const display = FINDING_SEVERITY_DISPLAY[severity];
                return (
                  <div key={severity} className="flex items-center justify-between gap-4 text-sm">
                    <dt className={cn("flex items-center gap-1.5 font-medium", display.textClassName)}>
                      <span className={cn("size-1.5 rounded-full", display.dotClassName)} aria-hidden />
                      {display.label}
                    </dt>
                    <dd className="text-technical text-muted-foreground">{count}</dd>
                  </div>
                );
              })}
            </dl>
          )}
        </div>
        <div>
          <p className="text-metadata">Evidence by source</p>
          {counts.bySource.length === 0 ? (
            <p className="mt-1.5 text-xs text-muted-foreground italic">No evidence recorded.</p>
          ) : (
            <dl className="mt-1.5 space-y-1">
              {counts.bySource.map((s) => (
                <div key={s.source} className="flex items-center justify-between gap-4 text-sm">
                  <dt className="text-foreground">{s.label}</dt>
                  <dd className="text-technical text-muted-foreground">{s.count}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>
      </div>
    </Card>
  );
}
