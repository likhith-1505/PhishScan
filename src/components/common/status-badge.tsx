import { cn } from "@/lib/utils";
import type { SeverityDisplay } from "@/lib/risk";

interface StatusBadgeProps {
  /**
   * The resolved display config to render — pass the result of a lookup
   * such as `RISK_CATEGORY_DISPLAY[category]`, `SIGNAL_SEVERITY_DISPLAY[severity]`,
   * or `FINDING_SEVERITY_DISPLAY[severity]`. Taking the resolved object
   * (rather than a raw enum value) keeps this component decoupled from any
   * one severity vocabulary and avoids ambiguity where different enums
   * happen to share string values.
   */
  display: Pick<SeverityDisplay, "label" | "dotClassName" | "badgeClassName">;
  size?: "sm" | "md";
  className?: string;
}

/**
 * The single component that renders a severity/risk badge anywhere in the
 * app. Always pairs color with a text label and a shape (dot), so severity
 * is never conveyed by color alone.
 */
export function StatusBadge({ display, size = "md", className }: StatusBadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border font-medium tracking-wide uppercase",
        size === "sm" ? "px-2 py-0.5 text-[11px]" : "px-2.5 py-1 text-xs",
        display.badgeClassName,
        className,
      )}
    >
      <span aria-hidden className={cn("size-1.5 rounded-full", display.dotClassName)} />
      {display.label}
    </span>
  );
}
