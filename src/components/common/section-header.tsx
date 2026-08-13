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
    <div className={cn("flex items-start justify-between gap-4", className)}>
      <div className="flex items-start gap-3">
        {icon ? (
          <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-md border border-border bg-muted text-muted-foreground">
            {icon}
          </span>
        ) : null}
        <div>
          <h2 className={cn(compact ? "text-sm font-semibold" : "text-lg font-semibold tracking-tight", "text-foreground")}>
            {title}
          </h2>
          {description ? (
            <p className="mt-1 max-w-2xl text-sm text-muted-foreground">{description}</p>
          ) : null}
        </div>
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}
