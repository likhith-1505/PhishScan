import { ChevronsUpDown } from "lucide-react";
import { cn } from "@/lib/utils";

/**
 * A styled wrapper around a real `<select>`.
 *
 * Deliberately still a native select rather than a Radix listbox: these are
 * short, flat option lists (verdict filter, sort order, settings section),
 * and the native control keeps full keyboard/screen-reader/mobile behavior
 * for free with no new dependency. What was wrong before was purely visual
 * — the unstyled control rendered as an OS dropdown that matched nothing
 * else in the product. `appearance-none` plus the same height, border,
 * radius and focus ring as `Input`/`Button` puts it back in the system.
 */
function Select({ className, children, ...props }: React.ComponentProps<"select">) {
  return (
    <div className="relative inline-flex min-w-0">
      <select
        data-slot="select"
        className={cn(
          "h-9 w-full min-w-0 appearance-none rounded-md border border-input bg-transparent py-1 pr-8 pl-2.5 text-sm text-foreground shadow-xs transition-[color,box-shadow] outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-50 dark:bg-input/30",
          className,
        )}
        {...props}
      >
        {children}
      </select>
      <ChevronsUpDown
        aria-hidden
        className="pointer-events-none absolute top-1/2 right-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
      />
    </div>
  );
}

export { Select };
