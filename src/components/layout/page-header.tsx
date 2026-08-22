import { cn } from "@/lib/utils";

interface PageHeaderProps {
  /** Small uppercase kicker above the title — the section of the product this page belongs to. */
  eyebrow: string;
  title: string;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  /** Rendered under the title block — a toolbar, a metadata strip, tabs. */
  children?: React.ReactNode;
  className?: string;
}

/**
 * The one page-level heading treatment, shared by every top-level surface
 * so the product reads as a single application.
 *
 * The title block is capped at a readable measure and the actions sit
 * beside it rather than at the far edge of the rail — on a wide viewport an
 * action button stranded 900px from its own heading reads as unrelated
 * chrome.
 */
export function PageHeader({ eyebrow, title, description, actions, children, className }: PageHeaderProps) {
  return (
    <header className={cn("border-b border-border pb-6", className)}>
      <div className="flex flex-wrap items-end justify-between gap-x-10 gap-y-4">
        <div className="min-w-0 max-w-2xl">
          <p className="text-eyebrow">{eyebrow}</p>
          <h1 className="text-page-title mt-2.5 text-foreground">{title}</h1>
          {description ? (
            <p className="mt-3 text-sm leading-relaxed text-muted-foreground">{description}</p>
          ) : null}
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
      {children ? <div className="mt-6">{children}</div> : null}
    </header>
  );
}
