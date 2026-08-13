import { cn } from "@/lib/utils";
import { Evidence } from "@/types/investigation";

interface EvidenceListProps {
  items: Evidence[];
  /** "rows" (label/value pairs, dense) or "grid" (compact cards, scannable). */
  variant?: "rows" | "grid";
  className?: string;
}

/**
 * Renders observed facts — plain data points, deliberately free of severity
 * styling, so evidence reads as "what we observed" rather than "what we
 * concluded". Reused for both the top-level Observed Evidence section and
 * the evidence attached to an individual finding.
 */
export function EvidenceList({ items, variant = "grid", className }: EvidenceListProps) {
  if (variant === "rows") {
    return (
      <dl className={cn("divide-y divide-border", className)}>
        {items.map((item, index) => (
          <div key={`${item.type}-${index}`} className="flex items-center justify-between gap-4 py-2.5 first:pt-0 last:pb-0">
            <dt className="text-sm text-muted-foreground">{item.label}</dt>
            <dd className="text-right font-mono text-sm text-foreground">{item.value}</dd>
          </div>
        ))}
      </dl>
    );
  }

  return (
    <div className={cn("grid grid-cols-2 gap-3 sm:grid-cols-4", className)}>
      {items.map((item, index) => (
        <div key={`${item.type}-${index}`} className="rounded-md border border-border px-3 py-2.5">
          <p className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">{item.label}</p>
          <p className="mt-0.5 truncate text-sm font-medium text-foreground" title={item.value}>
            {item.value}
          </p>
          {item.source ? <p className="mt-0.5 text-[11px] text-muted-foreground">{item.source}</p> : null}
        </div>
      ))}
    </div>
  );
}
