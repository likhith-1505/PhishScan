"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import { Command, useCommandRegistry } from "@/hooks/use-command-registry";

function matches(command: Command, query: string): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  if (command.label.toLowerCase().includes(q)) return true;
  if (command.group.toLowerCase().includes(q)) return true;
  return command.keywords?.some((k) => k.toLowerCase().includes(q)) ?? false;
}

/**
 * Cmd/Ctrl+K command palette. Reads its list from `useCommandRegistry` —
 * the same registry the N/G/R shortcuts run commands through — so an
 * action only ever appears here while it's genuinely executable right
 * now; there is no separate, potentially-stale list of "things the
 * palette can do". Hand-rolled rather than a component library: fuzzy
 * substring filtering, arrow-key navigation, and Enter/Escape are the
 * whole feature, and Radix's `Dialog` already provides the modal
 * mechanics (focus trap, Escape-to-close, overlay click) for free.
 */
export function CommandPalette() {
  const { commands } = useCommandRegistry();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen((prev) => !prev);
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  const filtered = useMemo(() => commands.filter((c) => matches(c, query)), [commands, query]);

  // Grouped purely for rendering — arrow-key navigation still operates on
  // `filtered`'s own flat order/index, so keyboard behavior is unaffected
  // by how the list happens to be visually sectioned. This is what
  // satisfies the Investigation Command Center's "grouped by type": those
  // entries are ordinary commands (see `lib/investigation-search.ts`)
  // whose `group` (Overview/Findings/Infrastructure/Relationships/
  // Evidence) just happens to render its own heading here, same as every
  // other command group.
  const groupedSections = useMemo(() => {
    const map = new Map<string, { command: Command; index: number }[]>();
    filtered.forEach((command, index) => {
      const list = map.get(command.group) ?? [];
      list.push({ command, index });
      map.set(command.group, list);
    });
    return [...map.entries()];
  }, [filtered]);

  // Reset the highlighted row whenever the visible list changes (a new
  // query, the palette re-opening) — during render, the same pattern
  // `investigate-workflow.tsx` and `infrastructure-graph.tsx` already use
  // for "reset derived state when an input changes", rather than an extra
  // effect + render round-trip.
  const [lastFilteredKey, setLastFilteredKey] = useState<string>("");
  const filteredKey = `${open}:${query}:${filtered.length}`;
  if (filteredKey !== lastFilteredKey) {
    setLastFilteredKey(filteredKey);
    setActiveIndex(0);
  }

  function runAndClose(command: Command) {
    setOpen(false);
    setQuery("");
    command.run();
  }

  function handleInputKeyDown(event: React.KeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((prev) => Math.min(prev + 1, Math.max(filtered.length - 1, 0)));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((prev) => Math.max(prev - 1, 0));
    } else if (event.key === "Enter") {
      event.preventDefault();
      const command = filtered[activeIndex];
      if (command) runAndClose(command);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        if (!next) setQuery("");
      }}
    >
      <DialogContent
        showCloseButton={false}
        className="surface-lit elevation-3 max-w-xl gap-0 rounded-xl border-border-strong bg-popover/95 p-0 backdrop-blur-md"
        onOpenAutoFocus={(event) => {
          event.preventDefault();
          inputRef.current?.focus();
        }}
        aria-label="Command palette"
      >
        <div className="flex items-center gap-2.5 border-b border-border px-4 py-3">
          <Search className="size-4 shrink-0 text-muted-foreground" aria-hidden />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleInputKeyDown}
            placeholder="Search commands, findings, infrastructure…"
            aria-label="Search commands"
            className="h-8 w-full bg-transparent font-mono text-[13px] text-foreground placeholder:font-sans placeholder:text-muted-foreground/70 focus:outline-none"
          />
          <kbd className="text-technical shrink-0 rounded-[5px] border border-border bg-surface-2 px-1.5 py-0.5 text-[10px] text-muted-foreground">
            Esc
          </kbd>
        </div>

        <div role="listbox" aria-label="Commands" className="max-h-[26rem] overflow-y-auto p-2">
          {filtered.length === 0 ? (
            <p className="px-2.5 py-6 text-center text-sm text-muted-foreground">No matching commands.</p>
          ) : (
            groupedSections.map(([group, rows]) => (
              <div key={group}>
                <p className="text-metadata px-2.5 pt-2 pb-1 first:pt-1">{group}</p>
                {rows.map(({ command, index }) => (
                  <button
                    key={command.id}
                    type="button"
                    role="option"
                    aria-selected={index === activeIndex}
                    onMouseEnter={() => setActiveIndex(index)}
                    onClick={() => runAndClose(command)}
                    className={cn(
                      "flex w-full items-center justify-between gap-3 rounded-md px-2.5 py-2 text-left text-sm outline-none transition-colors duration-100 focus-visible:ring-2 focus-visible:ring-ring/60",
                      index === activeIndex ? "bg-surface-2 text-foreground" : "text-muted-foreground",
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span className="truncate">{command.label}</span>
                    </span>
                    {command.shortcut ? (
                      <kbd className="text-technical shrink-0 rounded-[5px] border border-border bg-surface-2 px-1.5 py-0.5 text-[10px] text-muted-foreground">
                        {command.shortcut}
                      </kbd>
                    ) : null}
                  </button>
                ))}
              </div>
            ))
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
