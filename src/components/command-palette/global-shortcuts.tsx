"use client";

import { useEffect } from "react";
import { useCommandRegistry } from "@/hooks/use-command-registry";

const SHORTCUT_COMMAND_ID: Record<string, string> = {
  n: "new-investigation",
  g: "focus-graph",
  r: "generate-report",
};

/**
 * The N/G/R single-key shortcuts. Each one runs whatever the command
 * registry currently has registered under that id — `focus-graph` and
 * `generate-report` are only ever registered by `investigate-workflow.tsx`
 * while an investigation is actually open (see its doc comment), so `g`/`r`
 * are silent no-ops everywhere else rather than needing their own
 * route/state checks here. Never fires while typing in a field, with a
 * modifier held, or with the command palette's own input focused (which is
 * itself just a field, so the same guard already covers it).
 */
export function GlobalShortcuts() {
  const { runIfAvailable } = useCommandRegistry();

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || target?.isContentEditable) return;

      const commandId = SHORTCUT_COMMAND_ID[event.key.toLowerCase()];
      if (!commandId) return;

      if (runIfAvailable(commandId)) {
        event.preventDefault();
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [runIfAvailable]);

  return null;
}
