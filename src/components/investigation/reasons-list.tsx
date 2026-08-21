import { ListChecks } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { StatusBadge } from "@/components/common/status-badge";
import { SIGNAL_SEVERITY_DISPLAY } from "@/lib/risk";
import { StructuredReason } from "@/types/investigation";

interface ReasonsListProps {
  reasons: StructuredReason[];
}

/** Structured, weighted reasons behind the verdict — "why it was flagged". */
export function ReasonsList({ reasons }: ReasonsListProps) {
  const sorted = [...reasons].sort((a, b) => b.weight - a.weight);

  return (
    <Card className="p-6">
      <SectionHeader
        title="Why it was flagged"
        description="Ranked contributors to the overall risk score."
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
              <div
                role="meter"
                aria-label={`${reason.label} contribution weight`}
                aria-valuenow={Math.round(reason.weight * 100)}
                aria-valuemin={0}
                aria-valuemax={100}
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
