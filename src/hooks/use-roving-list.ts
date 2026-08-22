"use client";

import { useCallback, useRef, useState } from "react";
import { usePreferences } from "@/hooks/use-preferences";

export interface UseRovingListOptions {
  itemCount: number;
  /** Enter on the active item. */
  onActivate?: (index: number) => void;
  /** Extra per-context keys (e.g. "o" to expand a finding, "c" to copy evidence). Return `true` once handled, so J/K/Home/End/Enter are never also applied to the same keypress. */
  onKey?: (event: React.KeyboardEvent, index: number) => boolean | void;
}

/**
 * The one J/K/Home/End/Enter list-cursor model, shared by Findings,
 * Evidence, investigation history, and the reports library — previously
 * about to become four hand-rolled copies of the same roving-tabindex
 * pattern `InvestigationTabBar` already established for the workspace tab
 * strip (only the active item sits in the page's tab order; arrow-style
 * keys move focus *and* the active index together). Each list item wires
 * `registerItem(index)` as its ref callback and `onKeyDown={(e) =>
 * handleKeyDown(e, index)}` on its own focusable element — the browser's
 * own focus system is what scopes these keys to "a list item has focus"
 * without a global listener or an `isTypingTarget` guard of its own.
 */
export function useRovingList({ itemCount, onActivate, onKey }: UseRovingListOptions) {
  const { preferences } = usePreferences();
  const shortcutsEnabled = preferences.general.keyboardShortcutsEnabled;
  const [activeIndex, setActiveIndexState] = useState(0);
  const itemRefs = useRef<(HTMLElement | null)[]>([]);

  // Clamp during render when the list shrinks out from under the current
  // index (a filter/search narrowing the results) — the same "adjust state
  // when a derived value changes" pattern already established elsewhere in
  // this codebase (e.g. `investigate-workflow.tsx`'s active-tab reset),
  // rather than an effect that would just re-set it a render later.
  if (itemCount > 0 && activeIndex >= itemCount) {
    setActiveIndexState(itemCount - 1);
  }

  const focusIndex = useCallback(
    (index: number) => {
      if (itemCount === 0) return;
      const clamped = Math.max(0, Math.min(itemCount - 1, index));
      setActiveIndexState(clamped);
      const el = itemRefs.current[clamped];
      el?.focus();
      el?.scrollIntoView({ block: "nearest" });
    },
    [itemCount],
  );

  const registerItem = useCallback(
    (index: number) => (el: HTMLElement | null) => {
      itemRefs.current[index] = el;
    },
    [],
  );

  const handleKeyDown = useCallback(
    (event: React.KeyboardEvent, index: number) => {
      // Settings → General → "Keyboard shortcuts" gates every contextual
      // key this hook handles. Native behavior is untouched either way —
      // Enter/Space still activate a focused `<button>`/`<a>` on their own;
      // this only turns off the *extra* J/K/Home/End/onKey layer on top.
      if (!shortcutsEnabled) return;
      if (onKey?.(event, index)) return;
      const lower = event.key.toLowerCase();
      if (lower === "j") {
        event.preventDefault();
        focusIndex(index + 1);
      } else if (lower === "k") {
        event.preventDefault();
        focusIndex(index - 1);
      } else if (event.key === "Home") {
        event.preventDefault();
        focusIndex(0);
      } else if (event.key === "End") {
        event.preventDefault();
        focusIndex(itemCount - 1);
      } else if (event.key === "Enter") {
        onActivate?.(index);
      }
    },
    [focusIndex, itemCount, onActivate, onKey, shortcutsEnabled],
  );

  return { activeIndex, setActiveIndex: setActiveIndexState, focusIndex, registerItem, handleKeyDown };
}
