import { METRIC_TONE_CLASSNAME, type MetricTone } from "@/lib/risk";
import { cn } from "@/lib/utils";

interface MetricCardProps {
  value: React.ReactNode;
  label: string;
  hint?: string;
  tone?: MetricTone;
  className?: string;
}

/**
 * A bordered, value-first metric tile — the large number the eye should
 * land on, with its caption underneath. Used for Risk Score, Confidence,
 * and Evidence Coverage at the top of a result. For a label-first inline
 * readout, see `Metric`.
 */
export function MetricCard({ value, label, hint, tone = "default", className }: MetricCardProps) {
  return (
    <div className={cn("rounded-md border border-border bg-muted/30 px-4 py-3.5", className)}>
      <p className={cn("text-3xl font-semibold tabular-nums tracking-tight", METRIC_TONE_CLASSNAME[tone])}>{value}</p>
      <p className="mt-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</p>
      {hint ? <p className="mt-1 text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  );
}
