import { cn } from "@/lib/utils";

interface ScoreMeterProps {
  label: string;
  value: number;
  /** Tailwind background class for the filled portion, e.g. "bg-red-500". */
  fillClassName?: string;
  hint?: string;
  className?: string;
}

/** A labeled 0-100 horizontal meter used for risk score, confidence, and evidence coverage. */
export function ScoreMeter({ label, value, fillClassName = "bg-foreground", hint, className }: ScoreMeterProps) {
  const clamped = Math.max(0, Math.min(100, value));

  return (
    <div className={cn("space-y-1.5", className)}>
      <div className="flex items-baseline justify-between">
        <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</span>
        <span className="text-sm font-semibold tabular-nums text-foreground">{Math.round(clamped)}</span>
      </div>
      <div
        role="meter"
        aria-label={label}
        aria-valuenow={Math.round(clamped)}
        aria-valuemin={0}
        aria-valuemax={100}
        className="h-1.5 w-full overflow-hidden rounded-full bg-muted"
      >
        <div
          className={cn("h-full rounded-full transition-[width] duration-500", fillClassName)}
          style={{ width: `${clamped}%` }}
        />
      </div>
      {hint ? <p className="text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  );
}
