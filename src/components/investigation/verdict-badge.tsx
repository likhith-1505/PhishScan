import { CLASSIFICATION_DISPLAY, RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { cn } from "@/lib/utils";
import { Classification, RiskCategory } from "@/types/investigation";

interface VerdictBadgeProps {
  riskCategory: RiskCategory;
  classification: Classification;
  size?: "md" | "lg";
  className?: string;
}

/**
 * The primary, large verdict indicator shown at the top of a result: an
 * icon (chosen by `classification` — what we believe this is) paired with
 * the risk-category label (colored by score bucket — how severe it is).
 * Text and icon always accompany the color, so severity is never conveyed
 * by color alone.
 */
export function VerdictBadge({ riskCategory, classification, size = "lg", className }: VerdictBadgeProps) {
  const risk = RISK_CATEGORY_DISPLAY[riskCategory];
  const Icon = CLASSIFICATION_DISPLAY[classification].icon;

  return (
    <div className={cn("flex items-center gap-2.5", className)}>
      <Icon className={cn(size === "lg" ? "size-7" : "size-5", "shrink-0", risk.textClassName)} aria-hidden />
      <span
        className={cn(
          "font-semibold tracking-wide uppercase",
          size === "lg" ? "text-2xl" : "text-base",
          risk.textClassName,
        )}
      >
        {risk.label}
      </span>
    </div>
  );
}
