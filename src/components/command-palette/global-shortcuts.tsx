"use client";

import { useEffect, useRef } from "react";
import { useCommandRegistry } from "@/hooks/use-command-registry";
import { usePreferences } from "@/hooks/use-preferences";

const CHORD_TIMEOUT_MS = 900;

/** Second key of the "G then X" global-navigation chord -> the command id it runs. */
const CHORD_TARGETS: Record<string, string> = {
  i: "go-investigate",
  r: "go-reports",
  t: "go-intelligence",
  s: "go-settings",
  a: "go-about",
};

function isTypingTarget(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  const tag = el?.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(el?.isContentEditable);
}

/**
 * The single global keyboard dispatcher — every contextual/global shortcut
 * in the app (chords, N, ?, per-view single keys like Report's V/D)
 * resolves through here, against the one command registry. Nothing
 * about "what a shortcut does" lives in this file; it only decides *which*
 * currently-registered command a keypress means:
 *
 * 1. Cmd/Ctrl+Shift+C is the one modifier combo recognized at all (copy the
 *    current investigation ID) — checked before the general "any modifier
 *    held → ignore" guard below, so plain Cmd/Ctrl+C and every other OS/
 *    browser shortcut stay untouched.
 * 2. Typing in a field → never intercepted otherwise either.
 * 3. A pending "g" chord resolves first — `G` then `I/R/T/S/A` navigates,
 *    matching whichever `go-*` command the chord key maps to.
 * 4. A context can claim bare "g" for itself — the investigation
 *    workspace's own "Infrastructure" tab jump, registered whenever an
 *    investigation is open — by registering a command with `shortcut: "G"`;
 *    that always wins over starting a new chord, so the same key means one
 *    obvious thing at a time rather than a race between two systems. Only
 *    ONE thing may ever claim bare "G" at a time — a second registration
 *    (e.g. the Report tab's own report-generation control) would silently
 *    lose every time (`.find()` on the flattened, registration-ordered
 *    command list), which is why `report-panel.tsx`'s "Generate report"
 *    deliberately has no bare-letter shortcut of its own.
 * 5. Otherwise, any single-character `shortcut` OR `altShortcut` a
 *    currently-mounted scope has registered fires directly — covering N,
 *    the workspace's G/F/E/R/C (and their 1–6/[/] digit fallbacks), Report's
 *    V/D, etc. A command that isn't registered right now (because it isn't
 *    genuinely executable) simply isn't found here, so a disabled/
 *    unavailable action can never fire — the same guarantee `runIfAvailable`
 *    already gives the command palette.
 *
 * Disabled entirely by Settings → General → "Keyboard shortcuts" — see
 * `preferences.general.keyboardShortcutsEnabled`. The command palette's own
 * ⌘/Ctrl+K listener (`command-palette.tsx`) is intentionally separate and
 * keeps working either way — opening it is an explicit UI action, not a
 * contextual shortcut.
 */
export function GlobalShortcuts() {
  const { commands, runIfAvailable } = useCommandRegistry();
  const { preferences } = usePreferences();
  const enabled = preferences.general.keyboardShortcutsEnabled;
  const pendingChordRef = useRef(false);
  const chordTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const commandsRef = useRef(commands);
  useEffect(() => {
    commandsRef.current = commands;
  });

  useEffect(() => {
    if (!enabled) {
      pendingChordRef.current = false;
      if (chordTimeoutRef.current) clearTimeout(chordTimeoutRef.current);
      return;
    }

    function clearChordTimer() {
      if (chordTimeoutRef.current) {
        clearTimeout(chordTimeoutRef.current);
        chordTimeoutRef.current = null;
      }
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (isTypingTarget(event.target)) return;
      const lower = event.key.toLowerCase();
      const liveCommands = commandsRef.current;

      // The one modifier combo this dispatcher recognizes at all —
      // Cmd/Ctrl+Shift+C — checked before the general modifier guard below
      // rejects everything else with a modifier held. Plain Cmd/Ctrl+C
      // (copy) and every other OS/browser shortcut are untouched.
      if ((event.metaKey || event.ctrlKey) && event.shiftKey && !event.altKey && lower === "c") {
        if (runIfAvailable("copy-investigation-id")) event.preventDefault();
        return;
      }
      if (event.metaKey || event.ctrlKey || event.altKey) return;

      if (pendingChordRef.current) {
        pendingChordRef.current = false;
        clearChordTimer();
        const commandId = CHORD_TARGETS[lower];
        if (commandId && runIfAvailable(commandId)) event.preventDefault();
        return;
      }

      // A context can claim bare "g" for itself — the investigation
      // workspace's own "Infrastructure" tab jump, or the Report tab's
      // "Generate report" — and that always wins over starting a new
      // global-navigation chord (see the module doc comment).
      const contextClaimsG = liveCommands.some((c) => c.shortcut?.toLowerCase() === "g");
      if (lower === "g" && !contextClaimsG) {
        pendingChordRef.current = true;
        clearChordTimer();
        chordTimeoutRef.current = setTimeout(() => {
          pendingChordRef.current = false;
        }, CHORD_TIMEOUT_MS);
        event.preventDefault();
        return;
      }

      const command = liveCommands.find(
        (c) =>
          (c.shortcut && c.shortcut.length === 1 && c.shortcut.toLowerCase() === lower) ||
          (c.altShortcut && c.altShortcut.length === 1 && c.altShortcut.toLowerCase() === lower),
      );
      if (command) {
        event.preventDefault();
        command.run();
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [enabled, runIfAvailable]);

  return null;
}
