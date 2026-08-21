"use client";

import { cn } from "@/lib/utils";

export const SETTINGS_SECTIONS = [
  { id: "general", label: "General" },
  { id: "investigation", label: "Investigation" },
  { id: "graph", label: "Graph" },
  { id: "reports", label: "Reports" },
  { id: "about", label: "About" },
] as const;

export type SettingsSection = (typeof SETTINGS_SECTIONS)[number]["id"];

export function isSettingsSection(value: string | null): value is SettingsSection {
  return value !== null && SETTINGS_SECTIONS.some((s) => s.id === value);
}

interface SettingsNavProps {
  active: SettingsSection;
  onChange: (section: SettingsSection) => void;
}

/**
 * A sidebar on desktop, a single compact `<select>` on mobile — not two
 * separate implementations of the same list, just two renderings of the
 * same five sections gated by breakpoint, matching how the rest of the
 * app (e.g. the header nav) already handles the same split.
 */
export function SettingsNav({ active, onChange }: SettingsNavProps) {
  return (
    <>
      <div className="sm:hidden">
        <label htmlFor="settings-section" className="sr-only">
          Settings section
        </label>
        <select
          id="settings-section"
          value={active}
          onChange={(e) => onChange(e.target.value as SettingsSection)}
          className="h-9 w-full rounded-sm border border-border bg-card px-2.5 text-sm text-foreground"
        >
          {SETTINGS_SECTIONS.map((section) => (
            <option key={section.id} value={section.id}>
              {section.label}
            </option>
          ))}
        </select>
      </div>

      <nav aria-label="Settings sections" className="hidden w-44 shrink-0 flex-col gap-0.5 sm:flex">
        {SETTINGS_SECTIONS.map((section) => {
          const isActive = section.id === active;
          return (
            <button
              key={section.id}
              type="button"
              aria-current={isActive ? "page" : undefined}
              onClick={() => onChange(section.id)}
              className={cn(
                "rounded-sm px-3 py-2 text-left text-sm font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                isActive ? "bg-muted text-foreground" : "text-muted-foreground hover:bg-muted/50 hover:text-foreground",
              )}
            >
              {section.label}
            </button>
          );
        })}
      </nav>
    </>
  );
}
