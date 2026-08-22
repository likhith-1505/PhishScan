import { cn } from "@/lib/utils";

interface EmptyStateProps {
  icon?: React.ReactNode;
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
  /**
   * "panel" — a standalone empty state (e.g. an entire page's content):
   * bordered, more presence, left-aligned. "inline" — nested inside an
   * already-bordered surface (a Card, a list slot): no border of its own,
   * compact, so two boxes don't stack.
   */
  variant?: "panel" | "inline";
}

export function EmptyState({ icon, title, description, action, className, variant = "panel" }: EmptyStateProps) {
  if (variant === "inline") {
    return (
      <div className={cn("flex items-start gap-3 py-2", className)}>
        {icon ? (
          <span className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-2 text-muted-foreground">
            {icon}
          </span>
        ) : null}
        <div className="space-y-1">
          <p className="text-sm font-medium text-foreground">{title}</p>
          {description ? <p className="max-w-md text-sm text-muted-foreground">{description}</p> : null}
          {action}
        </div>
      </div>
    );
  }

  return (
    <div
      className={cn(
        "relative flex flex-col items-start gap-3 overflow-hidden rounded-md border border-border bg-surface-2/50 px-6 py-8 text-left",
        className,
      )}
    >
      {/* A small technical corner accent — this is a system waiting for
          real data, not a broken/placeholder page. */}
      <span aria-hidden className="absolute top-0 right-0 h-8 w-8 border-r border-t border-border/60" />
      {icon ? (
        <span className="flex size-9 items-center justify-center rounded-lg border border-border bg-surface-1 text-muted-foreground">
          {icon}
        </span>
      ) : null}
      <div className="space-y-1.5">
        <p className="text-sm font-semibold text-foreground">{title}</p>
        {description ? <p className="max-w-sm text-sm leading-relaxed text-muted-foreground">{description}</p> : null}
      </div>
      {action}
    </div>
  );
}
