import { clsx, type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";

/**
 * `cn` = clsx + tailwind-merge, with one required piece of configuration.
 *
 * The design system defines its own typography utilities in `globals.css`
 * (`text-display`, `text-page-title`, `text-section-title`, `text-eyebrow`,
 * `text-metadata`, `text-technical`, `text-numeric`, `text-caption`). Out of
 * the box tailwind-merge classifies anything matching `text-*` as a
 * font-size/colour utility, so `cn("text-metadata", "text-amber-500")`
 * silently DROPPED `text-metadata` as a conflicting earlier class — the
 * severity labels on graph nodes rendered at body size in sentence case
 * while identical labels without a colour class rendered correctly.
 *
 * Registering them as their own class group makes them composable with
 * colour utilities (which is exactly how they are meant to be used: a
 * metadata label tinted by severity) while still de-duplicating against
 * each other.
 */
const twMerge = extendTailwindMerge<"phishscan-type">({
  extend: {
    classGroups: {
      "phishscan-type": [
        "text-display",
        "text-page-title",
        "text-section-title",
        "text-eyebrow",
        "text-metadata",
        "text-technical",
        "text-numeric",
        "text-caption",
      ],
    },
  },
});

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
