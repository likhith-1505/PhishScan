import { formatPercent, formatScore } from "@/lib/format";
import { RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { cn } from "@/lib/utils";
import { RiskCategory } from "@/types/investigation";

interface RiskScoreProps {
  riskScore: number;
  riskCategory: RiskCategory;
  confidence: number;
  evidenceCoverage: number;
  className?: string;
}

function CompactStat({ label, value }: { label: string; value: number }) {
  const clamped = Math.max(0, Math.min(100, value));
  return (
    <div>
      {/* Label and value on one baseline, meter full-width beneath. The
          label used to share a narrow two-column grid with the meter, which
          squeezed the bar to a stub and wrapped "Evidence coverage" onto a
          second line. */}
      <div className="flex items-baseline justify-between gap-2">
        <p className="text-metadata truncate">{label}</p>
        <p className="shrink-0 font-mono text-xs font-medium tabular-nums text-foreground">{formatPercent(value)}</p>
      </div>
      <div
        role="meter"
        aria-label={label}
        aria-valuenow={Math.round(clamped)}
        aria-valuemin={0}
        aria-valuemax={100}
        className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-muted"
      >
        <div className="h-full rounded-full bg-foreground/50" style={{ width: `${clamped}%` }} />
      </div>
    </div>
  );
}

/**
 * The quantitative anchor of a result: a large risk score with its threat
 * label, plus confidence and evidence coverage as compact supporting bars —
 * not three equal-weight tiles. No circular gauge; the number does the work.
 */
export function RiskScore({ riskScore, riskCategory, confidence, evidenceCoverage, className }: RiskScoreProps) {
  const display = RISK_CATEGORY_DISPLAY[riskCategory];

  return (
    <div className={cn("flex flex-col gap-4", className)}>
      <div>
        <p className="text-metadata">Risk score</p>
        <div className="mt-1 flex items-baseline gap-1.5">
          <span className={cn("text-[3.25rem] leading-none font-semibold tracking-tight tabular-nums", display.textClassName)}>
            {formatScore(riskScore)}
          </span>
          <span className="text-base font-medium text-muted-foreground">/100</span>
        </div>
        <p className={cn("mt-2 text-xs font-semibold tracking-[0.14em] uppercase", display.textClassName)}>
          {display.label}
        </p>
      </div>
      <div className="space-y-3 border-t border-border pt-4">
        <CompactStat label="Confidence" value={confidence} />
        <CompactStat label="Evidence coverage" value={evidenceCoverage} />
      </div>
    </div>
  );
}
