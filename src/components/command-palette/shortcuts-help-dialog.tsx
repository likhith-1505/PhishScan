"use client";

import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { ShortcutsList } from "@/components/command-palette/shortcuts-list";
import { useRegisterCommands } from "@/hooks/use-command-registry";

/**
 * The `?` shortcuts overlay — read-only, so it's safe to keep open while
 * scanning. Renders `ShortcutsList`, the same grouped view Settings →
 * General's disclosure uses, so there is exactly one rendering of "what
 * shortcuts exist right now" rather than a second, hand-maintained copy.
 */
export function ShortcutsHelpDialog() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");

  const helpCommand = useMemo(
    () => [
      {
        id: "open-shortcuts-help",
        label: "Keyboard shortcuts",
        group: "Application",
        shortcut: "?",
        keywords: ["help", "shortcuts", "keys"],
        run: () => setOpen(true),
      },
    ],
    [],
  );
  useRegisterCommands("shortcuts-help", helpCommand);

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        if (!next) setQuery("");
      }}
    >
      <DialogContent className="max-w-lg gap-0 p-0">
        <DialogHeader className="border-b border-border px-4 py-3.5 pr-10">
          <DialogTitle>Keyboard shortcuts</DialogTitle>
          <DialogDescription>Every shortcut that currently works, grouped by where it applies.</DialogDescription>
        </DialogHeader>
        <div className="border-b border-border px-4 py-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground/60" aria-hidden />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search shortcuts…"
              aria-label="Search shortcuts"
              autoFocus
              className="h-8 w-full rounded-lg border border-border bg-surface-1 pr-2 pl-8 text-xs text-foreground placeholder:text-muted-foreground/70 focus-visible:border-brand/40 focus-visible:outline-none"
            />
          </div>
        </div>
        <div className="max-h-[26rem] overflow-y-auto p-4">
          <ShortcutsList query={query} />
        </div>
      </DialogContent>
    </Dialog>
  );
}
