import { formatPercent } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * A labelled 0–100 meter for the assessment's supporting metrics
 * (confidence, evidence coverage).
 *
 * Deliberately neutral: these describe how much the system knows, not how
 * dangerous the target is, so they never borrow the severity ramp. The
 * severity colours stay reserved for actual threat state.
 */
export function ConfidenceMeter({
  label,
  value,
  className,
}: {
  label: string;
  value: number;
  className?: string;
}) {
  const clamped = Math.max(0, Math.min(100, value));
  return (
    <div className={cn("min-w-0", className)}>
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-metadata truncate">{label}</span>
        <span className="text-technical shrink-0 text-[11px] tabular-nums">{formatPercent(value)}</span>
      </div>
      <div
        role="meter"
        aria-label={label}
        aria-valuenow={Math.round(clamped)}
        aria-valuemin={0}
        aria-valuemax={100}
        className="mt-1.5 h-[3px] w-full overflow-hidden rounded-full bg-border-strong"
      >
        <div
          className="h-full rounded-full bg-foreground/45 transition-[width] duration-700 ease-out"
          style={{ width: `${clamped}%` }}
        />
      </div>
    </div>
  );
}
