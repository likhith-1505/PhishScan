import { useSyncExternalStore } from "react";

function subscribeNever() {
  return () => {};
}

/**
 * True only once this component has actually hydrated on the client.
 * Anything derived from `localStorage` or another client-only source of
 * truth (the resolved theme, this app's own stored preferences) is unknown
 * during SSR and during the client's first pre-hydration pass — using it
 * before this flips to `true` would either throw or produce a hydration
 * mismatch. `useSyncExternalStore`'s `getServerSnapshot` gives the server
 * (and that first client pass) a fixed `false`, then flips to `true` on the
 * next client paint — the React-recommended way to do this without a
 * `setState` inside `useEffect`. Shared by `ThemeToggle` and
 * `PreferencesProvider`, which both have exactly this problem.
 */
export function useMounted(): boolean {
  return useSyncExternalStore(
    subscribeNever,
    () => true,
    () => false,
  );
}
