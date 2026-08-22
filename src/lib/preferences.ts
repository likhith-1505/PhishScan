/**
 * PhishScan's one client preference store — a single typed model, a single
 * `localStorage` key, versioned for future migrations. Every setting in
 * `/settings` reads and writes through this module; nothing elsewhere in
 * the app calls `localStorage.getItem`/`setItem` directly for user
 * preferences (see `use-preferences.tsx` for the reactive hook built on
 * top of this).
 *
 * Deliberately narrow: this is a UI-preference store, not a backend
 * configuration service. It holds only settings that genuinely change how
 * the app behaves (see each section's doc comment in `use-preferences.tsx`
 * / the Settings page for what each field actually wires into) — never a
 * setting that would do nothing.
 */

export const PREFERENCES_STORAGE_KEY = "phishscan:preferences";
export const PREFERENCES_VERSION = 1;

export type LandingBehavior = "new-investigation" | "history";
export type Density = "comfortable" | "compact";
export type PostInvestigationTab = "overview" | "findings" | "infrastructure";
export type ReinvestigationBehavior = "confirm" | "immediate";
export type ListSortOrder = "newest" | "oldest" | "risk" | "findings";
export type GraphDefaultView = "all" | "focus" | "one-hop";
export type GraphDefaultDirection = "both" | "incoming" | "outgoing";
export type ReportPostGenerationBehavior = "open-preview" | "stay";

export interface GeneralPreferences {
  /** Where `/investigate` (no query params) draws attention on load — the page itself is unchanged, only whether it scrolls to the input or the history list. */
  landingBehavior: LandingBehavior;
  /** Auto-focus the URL field on the investigate landing page. */
  autoFocusUrlInput: boolean;
  /** Whether the last-typed (not necessarily submitted) URL is remembered and pre-filled next time. */
  rememberLastUrlInput: boolean;
  /** The remembered value itself — empty string when there is none, or when `rememberLastUrlInput` is off. */
  lastUrlInput: string;
  density: Density;
  /**
   * Master switch for every contextual/global keyboard shortcut (chords,
   * single-key navigation, list/graph cursor movement). When `false`,
   * normal browser and application behavior is entirely untouched — only
   * the shortcut *dispatchers* stop listening. The command palette itself
   * (⌘/Ctrl+K) is an explicit, deliberate UI action rather than a
   * contextual shortcut, so it keeps working either way — see
   * `global-shortcuts.tsx`.
   */
  keyboardShortcutsEnabled: boolean;
}

export interface InvestigationPreferences {
  /** Which tab a completed investigation opens on. */
  postInvestigationTab: PostInvestigationTab;
  /** Whether "Re-investigate" asks for confirmation before starting a new run. */
  reinvestigationBehavior: ReinvestigationBehavior;
  /** Default sort for the investigation history table. */
  historySort: ListSortOrder;
}

export interface GraphPreferences {
  defaultView: GraphDefaultView;
  defaultDirection: GraphDefaultDirection;
  autoFitOnOpen: boolean;
  showProvenance: boolean;
  showNodeLabels: boolean;
}

export interface ReportPreferences {
  postGenerationBehavior: ReportPostGenerationBehavior;
  librarySort: ListSortOrder;
}

export interface Preferences {
  preferencesVersion: number;
  general: GeneralPreferences;
  investigation: InvestigationPreferences;
  graph: GraphPreferences;
  reports: ReportPreferences;
}

export const DEFAULT_PREFERENCES: Preferences = {
  preferencesVersion: PREFERENCES_VERSION,
  general: {
    landingBehavior: "new-investigation",
    autoFocusUrlInput: true,
    rememberLastUrlInput: false,
    lastUrlInput: "",
    density: "comfortable",
    keyboardShortcutsEnabled: true,
  },
  investigation: {
    postInvestigationTab: "overview",
    reinvestigationBehavior: "confirm",
    historySort: "newest",
  },
  graph: {
    defaultView: "all",
    defaultDirection: "both",
    autoFitOnOpen: true,
    showProvenance: true,
    showNodeLabels: true,
  },
  reports: {
    postGenerationBehavior: "open-preview",
    librarySort: "newest",
  },
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function pickEnum<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return typeof value === "string" && (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
}

function pickBool(value: unknown, fallback: boolean): boolean {
  return typeof value === "boolean" ? value : fallback;
}

function pickString(value: unknown, fallback: string): string {
  return typeof value === "string" ? value : fallback;
}

/**
 * Rebuilds a `Preferences` object field-by-field from whatever was in
 * storage, falling back to a documented default for any field that's
 * missing, the wrong type, or an unrecognized enum value — a malformed or
 * partially-old value for one setting never invalidates the rest. This is
 * also, deliberately, the one function a future `preferencesVersion` bump
 * would extend (e.g. mapping a renamed field) rather than a separate
 * migration pipeline — see the module doc comment on staying a UI
 * preference store, not a configuration service.
 */
function sanitizePreferences(input: unknown): Preferences {
  const raw = isPlainObject(input) ? input : {};
  const general = isPlainObject(raw.general) ? raw.general : {};
  const investigation = isPlainObject(raw.investigation) ? raw.investigation : {};
  const graph = isPlainObject(raw.graph) ? raw.graph : {};
  const reports = isPlainObject(raw.reports) ? raw.reports : {};

  return {
    preferencesVersion: PREFERENCES_VERSION,
    general: {
      landingBehavior: pickEnum(general.landingBehavior, ["new-investigation", "history"], DEFAULT_PREFERENCES.general.landingBehavior),
      autoFocusUrlInput: pickBool(general.autoFocusUrlInput, DEFAULT_PREFERENCES.general.autoFocusUrlInput),
      rememberLastUrlInput: pickBool(general.rememberLastUrlInput, DEFAULT_PREFERENCES.general.rememberLastUrlInput),
      lastUrlInput: pickString(general.lastUrlInput, DEFAULT_PREFERENCES.general.lastUrlInput),
      density: pickEnum(general.density, ["comfortable", "compact"], DEFAULT_PREFERENCES.general.density),
      keyboardShortcutsEnabled: pickBool(general.keyboardShortcutsEnabled, DEFAULT_PREFERENCES.general.keyboardShortcutsEnabled),
    },
    investigation: {
      postInvestigationTab: pickEnum(
        investigation.postInvestigationTab,
        ["overview", "findings", "infrastructure"],
        DEFAULT_PREFERENCES.investigation.postInvestigationTab,
      ),
      reinvestigationBehavior: pickEnum(
        investigation.reinvestigationBehavior,
        ["confirm", "immediate"],
        DEFAULT_PREFERENCES.investigation.reinvestigationBehavior,
      ),
      historySort: pickEnum(
        investigation.historySort,
        ["newest", "oldest", "risk", "findings"],
        DEFAULT_PREFERENCES.investigation.historySort,
      ),
    },
    graph: {
      defaultView: pickEnum(graph.defaultView, ["all", "focus", "one-hop"], DEFAULT_PREFERENCES.graph.defaultView),
      defaultDirection: pickEnum(
        graph.defaultDirection,
        ["both", "incoming", "outgoing"],
        DEFAULT_PREFERENCES.graph.defaultDirection,
      ),
      autoFitOnOpen: pickBool(graph.autoFitOnOpen, DEFAULT_PREFERENCES.graph.autoFitOnOpen),
      showProvenance: pickBool(graph.showProvenance, DEFAULT_PREFERENCES.graph.showProvenance),
      showNodeLabels: pickBool(graph.showNodeLabels, DEFAULT_PREFERENCES.graph.showNodeLabels),
    },
    reports: {
      postGenerationBehavior: pickEnum(
        reports.postGenerationBehavior,
        ["open-preview", "stay"],
        DEFAULT_PREFERENCES.reports.postGenerationBehavior,
      ),
      librarySort: pickEnum(reports.librarySort, ["newest", "oldest", "risk", "findings"], DEFAULT_PREFERENCES.reports.librarySort),
    },
  };
}

/** True when `localStorage` is reachable — private browsing / disabled storage / non-browser (SSR) all resolve to `false` rather than throwing. */
export function isStorageAvailable(): boolean {
  if (typeof window === "undefined") return false;
  try {
    const probeKey = "__phishscan_storage_probe__";
    window.localStorage.setItem(probeKey, "1");
    window.localStorage.removeItem(probeKey);
    return true;
  } catch {
    return false;
  }
}

/**
 * Reads and validates stored preferences. Any failure mode — no value yet,
 * unreadable storage, invalid JSON, an object that isn't the shape we
 * expect, a `preferencesVersion` from the future or past — falls back to
 * `DEFAULT_PREFERENCES` (per-field, via `sanitizePreferences`) rather than
 * throwing or leaving the app in a broken state.
 */
export function loadPreferences(): Preferences {
  if (!isStorageAvailable()) return DEFAULT_PREFERENCES;
  try {
    const raw = window.localStorage.getItem(PREFERENCES_STORAGE_KEY);
    if (!raw) return DEFAULT_PREFERENCES;
    const parsed: unknown = JSON.parse(raw);
    return sanitizePreferences(parsed);
  } catch {
    return DEFAULT_PREFERENCES;
  }
}

/** Persists preferences immediately — there is no "unsaved changes" state anywhere in Settings. Silently no-ops if storage isn't available. */
export function savePreferences(preferences: Preferences): void {
  if (!isStorageAvailable()) return;
  try {
    window.localStorage.setItem(PREFERENCES_STORAGE_KEY, JSON.stringify(preferences));
  } catch {
    // Quota exceeded or storage revoked mid-session — preferences simply
    // stop persisting; nothing to recover from mid-write.
  }
}

/** Removes the stored preferences entirely — the "Clear local application data" action. Returns the app to `DEFAULT_PREFERENCES` on next read. */
export function clearStoredPreferences(): void {
  if (!isStorageAvailable()) return;
  try {
    window.localStorage.removeItem(PREFERENCES_STORAGE_KEY);
  } catch {
    // Nothing else stored locally by this app — see use-preferences.tsx.
  }
}
