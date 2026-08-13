import { cn } from "@/lib/utils";
import { METRIC_TONE_CLASSNAME, type MetricTone } from "@/lib/risk";

interface MetricProps {
  label: string;
  value: React.ReactNode;
  hint?: string;
  tone?: MetricTone;
  className?: string;
}

/** A labeled numeric/short readout, label above value. For a bordered, value-first tile, see `MetricCard`. */
export function Metric({ label, value, hint, tone = "default", className }: MetricProps) {
  return (
    <div className={cn("flex flex-col gap-1", className)}>
      <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</span>
      <span className={cn("text-2xl font-semibold tabular-nums tracking-tight", METRIC_TONE_CLASSNAME[tone])}>
        {value}
      </span>
      {hint ? <span className="text-xs text-muted-foreground">{hint}</span> : null}
    </div>
  );
}
