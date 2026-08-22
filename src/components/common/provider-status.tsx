import { PROVIDER_STATE_DISPLAY } from "@/lib/risk";
import { cn } from "@/lib/utils";

interface ProviderStatusProps {
  state: "available" | "empty" | "unavailable" | "simulated";
  label: string;
  /** "dot" — just the colored dot + label, for a dense inline list (Overview's teaser). "text" — the dot plus the Available/Unavailable word instead of the provider name (Assessment tab). */
  variant?: "dot" | "text";
  /** Overrides the "dot" variant's default small/muted label styling — e.g. the Diagnostics panel's normal-size list rows. Ignored in "text" variant, which always uses the state's own color. */
  labelClassName?: string;
  className?: string;
}

/**
 * The one available/unavailable indicator for an enrichment provider —
 * previously hand-rolled with the same emerald/red dot in three places
 * (Overview's teaser, the Assessment tab's provider grid, and the
 * Diagnostics panel). Deliberately its own small component rather than
 * `StatusBadge`: this is a binary success/failure state, not a threat
 * severity, so it stays visually distinct from the severity badge family.
 */
export function ProviderStatus({ state, label, variant = "dot", labelClassName, className }: ProviderStatusProps) {
  const display = PROVIDER_STATE_DISPLAY[state];
  return (
    <span className={cn("inline-flex items-center gap-1.5", className)}>
      <span aria-hidden className={cn("size-1.5 shrink-0 rounded-full", display.dotClassName)} />
      <span
        className={cn(
          variant === "text" ? cn("text-sm font-medium", display.textClassName) : (labelClassName ?? "text-[11px] text-muted-foreground"),
        )}
      >
        {variant === "text" ? display.label : label}
      </span>
    </span>
  );
}
