"use client";

import { useIsMac } from "@/hooks/use-platform";
import { cn } from "@/lib/utils";

const CONNECTORS = new Set(["then", "or", "/", "–", "-", "…"]);

/**
 * The one place a keyboard shortcut gets rendered as a visual badge —
 * command palette rows, this Settings disclosure, tooltips, the shortcuts
 * help overlay. Takes a plain display string (e.g. `"G then I"`, `"J / K"`,
 * `"$mod+K"`, `"1–6"`) rather than a structured object: shortcuts are
 * already just display strings on `Command.shortcut` (see
 * `use-command-registry.tsx`), so this stays a pure formatter, never a
 * second source of truth for what a shortcut actually is.
 *
 * `$mod` is the one portable token: it renders as "⌘" on macOS and "Ctrl"
 * everywhere else, detected via `useIsMac` rather than a hard-coded label.
 */
export function ShortcutBadge({ keys, className }: { keys: string; className?: string }) {
  const isMac = useIsMac();
  const resolved = keys.replace(/\$mod/g, isMac ? "⌘" : "Ctrl");
  const tokens = resolved.split(" ").filter(Boolean);

  return (
    <span className={cn("inline-flex items-center gap-1", className)}>
      {tokens.map((token, index) => {
        const isConnector = CONNECTORS.has(token.toLowerCase());
        return (
          <span
            key={index}
            className={cn(
              isConnector
                ? "text-[10px] text-muted-foreground"
                : "text-technical rounded-sm border border-border bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground",
            )}
          >
            {token}
          </span>
        );
      })}
    </span>
  );
}
