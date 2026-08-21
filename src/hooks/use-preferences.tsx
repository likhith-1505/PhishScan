"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { useMounted } from "@/hooks/use-mounted";
import {
  DEFAULT_PREFERENCES,
  GeneralPreferences,
  GraphPreferences,
  InvestigationPreferences,
  Preferences,
  ReportPreferences,
  clearStoredPreferences,
  loadPreferences,
  savePreferences,
} from "@/lib/preferences";

interface PreferencesContextValue {
  preferences: Preferences;
  /** True once the client has actually read `localStorage` — see the hydration note below. */
  hydrated: boolean;
  updateGeneral: (patch: Partial<GeneralPreferences>) => void;
  updateInvestigation: (patch: Partial<InvestigationPreferences>) => void;
  updateGraph: (patch: Partial<GraphPreferences>) => void;
  updateReports: (patch: Partial<ReportPreferences>) => void;
  /** Restores every setting to its documented default. Does not clear other local data. */
  resetPreferences: () => void;
  /** Removes the stored preferences key entirely and returns to defaults — the "Clear local application data" action. This app stores nothing else client-side (investigations/reports live on the backend; theme is `next-themes`'s own key) — see the confirmation dialog in Settings for the exact, honest scope of what this removes. */
  clearLocalData: () => void;
}

const PreferencesContext = createContext<PreferencesContextValue | null>(null);

export function PreferencesProvider({ children }: { children: React.ReactNode }) {
  const mounted = useMounted();
  const [stored, setStored] = useState<Preferences>(DEFAULT_PREFERENCES);
  const [loadedOnce, setLoadedOnce] = useState(false);

  // Load the real value exactly once, right after mount — not in a lazy
  // `useState` initializer, which would run during the server render's
  // matching client pass and disagree with the SSR HTML before hydration
  // finishes. See `useMounted`'s doc comment.
  if (mounted && !loadedOnce) {
    setLoadedOnce(true);
    setStored(loadPreferences());
  }

  const preferences = mounted ? stored : DEFAULT_PREFERENCES;

  // Density is the one preference that has to reach plain CSS rather than
  // a React prop — `Card`'s `--card-spacing` custom property (see
  // `card.tsx`/`globals.css`) is overridden by a `[data-density="compact"]`
  // selector, so every Card in the tree responds without threading a prop
  // through the whole component graph. Only Card-based spacing is affected
  // by this — see the Density row's description in `general-section.tsx`.
  useEffect(() => {
    document.documentElement.dataset.density = preferences.general.density;
  }, [preferences.general.density]);

  const persist = useCallback((next: Preferences) => {
    setStored(next);
    savePreferences(next);
  }, []);

  const updateGeneral = useCallback(
    (patch: Partial<GeneralPreferences>) => {
      persist({ ...preferences, general: { ...preferences.general, ...patch } });
    },
    [preferences, persist],
  );
  const updateInvestigation = useCallback(
    (patch: Partial<InvestigationPreferences>) => {
      persist({ ...preferences, investigation: { ...preferences.investigation, ...patch } });
    },
    [preferences, persist],
  );
  const updateGraph = useCallback(
    (patch: Partial<GraphPreferences>) => {
      persist({ ...preferences, graph: { ...preferences.graph, ...patch } });
    },
    [preferences, persist],
  );
  const updateReports = useCallback(
    (patch: Partial<ReportPreferences>) => {
      persist({ ...preferences, reports: { ...preferences.reports, ...patch } });
    },
    [preferences, persist],
  );
  const resetPreferences = useCallback(() => {
    persist(DEFAULT_PREFERENCES);
  }, [persist]);
  const clearLocalData = useCallback(() => {
    clearStoredPreferences();
    setStored(DEFAULT_PREFERENCES);
  }, []);

  const value = useMemo<PreferencesContextValue>(
    () => ({
      preferences,
      hydrated: mounted,
      updateGeneral,
      updateInvestigation,
      updateGraph,
      updateReports,
      resetPreferences,
      clearLocalData,
    }),
    [preferences, mounted, updateGeneral, updateInvestigation, updateGraph, updateReports, resetPreferences, clearLocalData],
  );

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

/** The one way any component reads or changes a preference — never a direct `localStorage` call. */
export function usePreferences(): PreferencesContextValue {
  const ctx = useContext(PreferencesContext);
  if (!ctx) throw new Error("usePreferences must be used within a PreferencesProvider");
  return ctx;
}
