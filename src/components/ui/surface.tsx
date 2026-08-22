"use client";

import { useRef, useState } from "react";
import { cn } from "@/lib/utils";

type Accent = "none" | "brand" | "data" | "critical" | "high" | "medium" | "low";

/**
 * The panel primitive for the whole product.
 *
 * A `Surface` is not a bordered rectangle. It is a lit plane: an elevation
 * step off the background, a hairline top highlight where the ambient light
 * catches its edge, a near-invisible border, and — when `interactive` — a
 * cursor-tracked accent bloom plus a small lift on hover.
 *
 * The bloom is driven by two CSS custom properties written from a single
 * pointer handler, so hovering never re-renders React. `accent` tints that
 * bloom; it is a *semantic* input (a critical finding blooms red, an
 * observed-data panel blooms cyan) and must never be chosen decoratively.
 */
const ACCENT_RGB: Record<Accent, string | null> = {
  none: null,
  brand: "var(--brand)",
  data: "var(--data)",
  critical: "oklch(0.62 0.22 22)",
  high: "oklch(0.66 0.19 42)",
  medium: "oklch(0.72 0.16 75)",
  low: "oklch(0.68 0.13 165)",
};

export function Surface({
  className,
  children,
  level = 1,
  accent = "none",
  interactive = false,
  lit = true,
  ...props
}: React.ComponentProps<"div"> & {
  /** Elevation step. 1 = resting panel, 2 = raised/popover, 3 = floating chrome. */
  level?: 1 | 2 | 3;
  accent?: Accent;
  /** Enables the cursor-tracked bloom and hover lift. */
  interactive?: boolean;
  /** The hairline top highlight. Off for surfaces that sit flush inside another. */
  lit?: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [bloom, setBloom] = useState(false);
  const accentColor = ACCENT_RGB[accent];

  function handlePointerMove(event: React.PointerEvent<HTMLDivElement>) {
    const el = ref.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty("--bloom-x", `${event.clientX - rect.left}px`);
    el.style.setProperty("--bloom-y", `${event.clientY - rect.top}px`);
  }

  return (
    <div
      ref={ref}
      data-slot="surface"
      data-accent={accent}
      onPointerMove={interactive ? handlePointerMove : undefined}
      onPointerEnter={interactive ? () => setBloom(true) : undefined}
      onPointerLeave={interactive ? () => setBloom(false) : undefined}
      className={cn(
        "relative rounded-lg border border-border bg-card text-card-foreground",
        lit && "surface-lit",
        level === 1 && "elevation-1",
        level === 2 && "elevation-2",
        level === 3 && "elevation-3",
        interactive &&
          "transition-surface hover:-translate-y-px hover:border-border-strong hover:elevation-2 focus-within:border-border-strong",
        className,
      )}
      {...props}
    >
      {interactive && accentColor ? (
        <span
          aria-hidden
          className="pointer-events-none absolute inset-0 rounded-[inherit] opacity-0 transition-opacity duration-200"
          style={{
            opacity: bloom ? 1 : 0,
            background: `radial-gradient(18rem circle at var(--bloom-x, 50%) var(--bloom-y, 0px), color-mix(in oklch, ${accentColor} 12%, transparent), transparent 70%)`,
          }}
        />
      ) : null}
      {children}
    </div>
  );
}

/**
 * A severity/status accent rule drawn down the leading edge of a Surface.
 * Kept as its own component so the colour mapping lives in one place and a
 * panel never hand-rolls a coloured border.
 */
export function AccentEdge({ accent, className }: { accent: Accent; className?: string }) {
  const color = ACCENT_RGB[accent];
  if (!color) return null;
  return (
    <span
      aria-hidden
      className={cn("absolute inset-y-0 left-0 w-px rounded-l-[inherit]", className)}
      style={{ background: `linear-gradient(to bottom, ${color}, transparent 85%)` }}
    />
  );
}
