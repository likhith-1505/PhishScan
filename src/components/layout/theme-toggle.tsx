"use client";

import { useSyncExternalStore } from "react";
import { Moon, Sun } from "lucide-react";
import { useTheme } from "next-themes";
import { Button } from "@/components/ui/button";

function subscribeNever() {
  return () => {};
}

/**
 * True only once this component has actually hydrated on the client.
 * `next-themes` resolves the real theme from `localStorage`/system
 * preference before React hydrates, so the client's *first* render already
 * knows `resolvedTheme` — but the server-rendered HTML never can. Without
 * this gate, the two renders disagree (the button's label/icon) and React
 * logs a hydration mismatch. `useSyncExternalStore`'s `getServerSnapshot`
 * gives the server (and the client's first, pre-hydration pass) a fixed
 * `false`, then flips to `true` on the client's next paint — the
 * React-recommended way to do this without a `setState` inside `useEffect`.
 */
function useMounted(): boolean {
  return useSyncExternalStore(
    subscribeNever,
    () => true,
    () => false,
  );
}

/**
 * Deliberate, not a naive color inversion: dark mode is the "premium
 * analyst workspace" surface, light mode the "clean high-density
 * investigation tool" surface — see `globals.css`'s `.dark` block and
 * `lib/risk.ts`'s paired light/dark severity classes, both tuned so threat
 * colors and graph nodes stay legible in either. This toggle only switches
 * which one is active.
 */
export function ThemeToggle() {
  const { resolvedTheme, setTheme } = useTheme();
  const mounted = useMounted();
  const isDark = mounted && resolvedTheme === "dark";

  return (
    <Button
      variant="ghost"
      size="icon-sm"
      aria-label={mounted ? `Switch to ${isDark ? "light" : "dark"} mode` : "Toggle theme"}
      onClick={() => setTheme(isDark ? "light" : "dark")}
    >
      {isDark ? <Sun className="size-4" aria-hidden /> : <Moon className="size-4" aria-hidden />}
    </Button>
  );
}
