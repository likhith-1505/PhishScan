import { cn } from "@/lib/utils";

interface NoticeProps {
  icon: React.ReactNode;
  /** Rendered on its own line above `children` — omit for a single flowing sentence (e.g. an inline bold lead-in inside `children` itself). */
  title?: string;
  children: React.ReactNode;
  /** "warning" — needs attention (partial evidence, experimental state). "success" — a confirming, validated state. Never used for threat severity — see `lib/risk.ts` for that palette. */
  tone?: "warning" | "success";
  /** "banner" — a full-width flush strip (e.g. directly under a workspace header). "box" — a self-contained rounded, bordered block inside a Card. */
  variant?: "banner" | "box";
  className?: string;
}

const TONE_CLASSNAME: Record<NonNullable<NoticeProps["tone"]>, { container: string; icon: string; title: string; body: string }> = {
  warning: {
    container: "border-amber-200 bg-amber-50 dark:border-amber-900/50 dark:bg-amber-950/20",
    icon: "text-amber-700 dark:text-amber-400",
    title: "text-amber-800 dark:text-amber-300",
    body: "text-amber-800/90 dark:text-amber-300/90",
  },
  success: {
    container: "border-emerald-200 bg-emerald-50 dark:border-emerald-900/50 dark:bg-emerald-950/20",
    icon: "text-emerald-700 dark:text-emerald-400",
    title: "text-emerald-800 dark:text-emerald-300",
    body: "text-emerald-800/90 dark:text-emerald-300/90",
  },
};

/**
 * The one inline notice treatment used for an honest, attention-worthy
 * statement about the investigation's own data (partial evidence,
 * experimental assessment state) — never a fabricated warning, and never
 * used for threat severity (that's `StatusBadge`/`lib/risk.ts`). Previously
 * duplicated verbatim (the same amber color values, hand-copied) between
 * `PartialEvidenceNotice` and the Assessment tab.
 */
export function Notice({ icon, title, children, tone = "warning", variant = "box", className }: NoticeProps) {
  const colors = TONE_CLASSNAME[tone];
  return (
    <div
      className={cn(
        "flex items-start gap-2.5",
        variant === "box" ? cn("rounded-md border p-4", colors.container) : cn("border-b", colors.container, "py-3"),
        className,
      )}
    >
      <span className={cn("mt-0.5 shrink-0", colors.icon)}>{icon}</span>
      <div>
        {title ? <p className={cn("text-sm font-semibold", colors.title)}>{title}</p> : null}
        <div className={cn("text-sm", title && "mt-1", colors.body)}>{children}</div>
      </div>
    </div>
  );
}
