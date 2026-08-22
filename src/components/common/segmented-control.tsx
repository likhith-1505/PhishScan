"use client";

import { cn } from "@/lib/utils";

interface SegmentedControlOption<T extends string> {
  value: T;
  label: string;
}

interface SegmentedControlProps<T extends string> {
  value: T;
  options: readonly SegmentedControlOption<T>[];
  onChange: (value: T) => void;
  "aria-label": string;
  className?: string;
}

/**
 * A small button-group choice control — the same visual pattern the
 * infrastructure graph's node inspector already uses for its View/Direction
 * toggles (`infrastructure-graph.tsx`), generalized here so Settings'
 * several multi-choice preferences (theme, density, sort order, ...) don't
 * introduce a second, differently-styled control for the same job. Not a
 * Radix primitive — a plain `role="radiogroup"` button row is enough for
 * 2-4 mutually exclusive options and keeps this dependency-free.
 */
export function SegmentedControl<T extends string>({
  value,
  options,
  onChange,
  className,
  ...rest
}: SegmentedControlProps<T>) {
  return (
    <div
      role="radiogroup"
      aria-label={rest["aria-label"]}
      className={cn("inline-flex overflow-hidden rounded-md border border-border", className)}
    >
      {options.map((option) => {
        const isActive = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={isActive}
            onClick={() => onChange(option.value)}
            className={cn(
              "px-2.5 py-1.5 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
              isActive ? "bg-brand/15 text-brand" : "text-muted-foreground hover:bg-muted hover:text-foreground",
            )}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}
