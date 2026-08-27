import { ListChecks } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { StatusBadge } from "@/components/common/status-badge";
import { SIGNAL_SEVERITY_DISPLAY } from "@/lib/risk";
import { SignalSeverity, StructuredReason } from "@/types/investigation";

interface ReasonsListProps {
  reasons: StructuredReason[];
}

const _ADVERSE: ReadonlySet<SignalSeverity> = new Set([
  SignalSeverity.Suspicious,
  SignalSeverity.HighRisk,
  SignalSeverity.Critical,
]);

/**
 * The findings behind the verdict, ordered by severity.
 *
 * The heading is conditional: "Why it was flagged" only when at least one
 * reason is actually adverse (Suspicious or worse). When every reason is
 * Info/Low — the common case for a clean domain, whose one "reason" is the
 * absence finding "No Corroborating Findings" — nothing was flagged, so the
 * card is titled "Checks performed" instead. Calling an absence of adverse
 * signal a reason a domain "was flagged" is the overclaim this avoids.
 *
 * `reason.weight` is a fixed per-severity ordering value, NOT a share of the
 * risk score (see `StructuredReason.weight` in the backend). Findings are
 * generated after fusion has already produced the score and never feed back
 * into it, so no reason has a contribution to report. The bar is a severity
 * indicator, not a score share.
 */
export function ReasonsList({ reasons }: ReasonsListProps) {
  const sorted = [...reasons].sort((a, b) => b.weight - a.weight);
  const flagged = reasons.some((r) => _ADVERSE.has(r.severity));

  return (
    <Card className="p-6">
      <SectionHeader
        title={flagged ? "Why it was flagged" : "Checks performed"}
        description={
          flagged
            ? "Findings behind this verdict, ordered by severity. Not a risk-score breakdown."
            : "The checks behind this verdict, ordered by severity. None raised an adverse signal."
        }
        icon={<ListChecks className="size-4" aria-hidden />}
      />
      <ol className="mt-5 space-y-4">
        {sorted.map((reason, index) => (
          <li key={reason.id} className="flex items-start gap-3">
            <span className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border border-border text-xs font-medium tabular-nums text-muted-foreground">
              {index + 1}
            </span>
            <div className="flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <p className="text-sm font-medium text-foreground">{reason.label}</p>
                <StatusBadge display={SIGNAL_SEVERITY_DISPLAY[reason.severity]} size="sm" />
              </div>
              <p className="mt-0.5 text-sm text-muted-foreground">{reason.description}</p>
              {/* A severity indicator, not a score share — the value is a
                  fixed constant per severity tier. */}
              <div
                role="img"
                aria-label={`Severity: ${reason.severity}`}
                className="mt-2 h-1 w-full max-w-40 overflow-hidden rounded-full bg-muted"
              >
                <div
                  className="h-full rounded-full bg-foreground/70"
                  style={{ width: `${Math.round(reason.weight * 100)}%` }}
                />
              </div>
            </div>
          </li>
        ))}
      </ol>
    </Card>
  );
}
