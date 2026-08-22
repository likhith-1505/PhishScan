import { cn } from "@/lib/utils";

interface PageHeaderProps {
  /** Small uppercase kicker above the title — the section of the product this page belongs to. */
  eyebrow: string;
  title: string;
  description?: React.ReactNode;
  /** Primary/secondary actions, right-aligned on desktop and wrapped below the title on narrow screens. */
  actions?: React.ReactNode;
  /** Rendered under the title block — a metadata strip, a toolbar, tabs. Sits inside the header's bottom rule. */
  children?: React.ReactNode;
  className?: string;
}

/**
 * The one page-level heading treatment. Every top-level surface (Reports,
 * Settings, Intelligence, About, Comparison, the investigation entry state)
 * used to hand-roll its own eyebrow/title/description/actions stack with
 * slightly different spacing and rule placement; this makes them one
 * component so the product reads as a single application.
 *
 * The description is capped at a readable measure rather than stretching to
 * the full container width — long single-line paragraphs across a 1440px
 * viewport were a large part of why these pages felt unconsidered.
 */
export function PageHeader({ eyebrow, title, description, actions, children, className }: PageHeaderProps) {
  return (
    <header className={cn("border-b border-border pb-5", className)}>
      <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-4">
        <div className="min-w-0">
          <p className="text-eyebrow">{eyebrow}</p>
          <h1 className="text-page-title mt-2 text-foreground">{title}</h1>
          {description ? (
            <p className="mt-2 max-w-xl text-sm leading-relaxed text-muted-foreground">{description}</p>
          ) : null}
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
      {children ? <div className="mt-5">{children}</div> : null}
    </header>
  );
}
