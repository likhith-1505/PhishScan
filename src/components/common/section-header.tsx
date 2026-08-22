import { cn } from "@/lib/utils";

interface SectionHeaderProps {
  title: string;
  description?: string;
  icon?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
  /** Renders a smaller eyebrow-style heading, e.g. inside a card. */
  compact?: boolean;
}

/** Consistent heading treatment for every section across the app. */
export function SectionHeader({ title, description, icon, action, className, compact }: SectionHeaderProps) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-x-4 gap-y-2", className)}>
      <div className="flex items-start gap-2.5">
        {icon ? (
          <span className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-2 text-muted-foreground">
            {icon}
          </span>
        ) : null}
        <div>
          <h2 className={cn(compact ? "text-sm font-semibold" : "text-section-title", "text-foreground")}>{title}</h2>
          {description ? <p className="mt-1 max-w-2xl text-sm text-muted-foreground">{description}</p> : null}
        </div>
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}
