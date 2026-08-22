import { cn } from "@/lib/utils";

interface LogoProps {
  className?: string;
  /** Show the "by Lukstack" line beneath the product name. */
  showLockup?: boolean;
}

/**
 * A hub-and-spoke network glyph — a larger "target" node connected to three
 * satellite nodes — echoing the infrastructure-relationship graph that is
 * the product's core capability. Custom-drawn, not a stock icon; safe to
 * swap for a designed mark later without touching call sites.
 */
function Mark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden>
      <path
        d="M12 12L12 6.5M12 12L6.75 15.5M12 12L17.25 15.5"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
      <circle cx="12" cy="12" r="2.75" fill="currentColor" />
      <circle cx="12" cy="5" r="1.6" fill="currentColor" fillOpacity="0.55" />
      <circle cx="5.75" cy="16.5" r="1.6" fill="currentColor" fillOpacity="0.55" />
      <circle cx="18.25" cy="16.5" r="1.6" fill="currentColor" fillOpacity="0.55" />
    </svg>
  );
}

/**
 * The brand mark: network glyph on an indigo tile, plus the wordmark. Use
 * `showLockup` for the "BY LUKSTACK" line wherever there's room for it.
 */
export function Logo({ className, showLockup = false }: LogoProps) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <span className="flex size-7 shrink-0 items-center justify-center rounded-[7px] bg-brand text-brand-foreground">
        <Mark className="size-4" />
      </span>
      <span className="flex flex-col leading-none">
        <span className="text-[15px] font-semibold tracking-tight whitespace-nowrap text-foreground">PhishScan</span>
        {/* The lockup is hidden on the narrowest screens rather than
            wrapped: the letter-spaced line cannot fit beside the nav at
            375px, and forcing it onto one line put every page into
            horizontal overflow. */}
        {showLockup ? (
          <span className="hidden text-[10px] font-semibold tracking-[0.14em] whitespace-nowrap text-muted-foreground uppercase min-[400px]:block">
            by Lukstack
          </span>
        ) : null}
      </span>
    </span>
  );
}
