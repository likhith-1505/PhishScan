"use client";

import { useRef } from "react";
import { cn } from "@/lib/utils";

export const INVESTIGATION_TABS = [
  "overview",
  "findings",
  "infrastructure",
  "evidence",
  "assessment",
  "report",
] as const;
export type InvestigationTab = (typeof INVESTIGATION_TABS)[number];

export const TAB_LABEL: Record<InvestigationTab, string> = {
  overview: "Overview",
  findings: "Findings",
  infrastructure: "Infrastructure",
  evidence: "Evidence",
  assessment: "Assessment",
  report: "Report",
};

interface InvestigationTabBarProps {
  active: InvestigationTab;
  onChange: (tab: InvestigationTab) => void;
  findingsCount: number;
}

/**
 * A compact tab row, not a generic dashboard tab strip — same subtle
 * underline-active treatment as the app header nav, so the workspace reads
 * as one product. Switching tabs is pure client state; nothing here ever
 * refetches the investigation (see `investigate-workflow.tsx`).
 *
 * Follows the WAI-ARIA tabs pattern's keyboard model: only the active tab
 * sits in the regular tab order (roving `tabindex`); Left/Right/Home/End
 * move focus *and* activate the tab (the "automatic activation" model most
 * users already expect from a tab strip like this one) without adding six
 * separate stops to the page's tab order.
 */
export function InvestigationTabBar({ active, onChange, findingsCount }: InvestigationTabBarProps) {
  const buttonRefs = useRef<Partial<Record<InvestigationTab, HTMLButtonElement | null>>>({});

  function focusAndActivate(tab: InvestigationTab) {
    onChange(tab);
    buttonRefs.current[tab]?.focus();
  }

  function handleKeyDown(event: React.KeyboardEvent, index: number) {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") nextIndex = (index + 1) % INVESTIGATION_TABS.length;
    else if (event.key === "ArrowLeft") nextIndex = (index - 1 + INVESTIGATION_TABS.length) % INVESTIGATION_TABS.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = INVESTIGATION_TABS.length - 1;

    if (nextIndex !== null) {
      event.preventDefault();
      focusAndActivate(INVESTIGATION_TABS[nextIndex]);
    }
  }

  return (
    <div
      role="tablist"
      aria-label="Investigation sections"
      className="flex items-center gap-1 overflow-x-auto border-b border-border"
    >
      {INVESTIGATION_TABS.map((tab, index) => {
        const isActive = tab === active;
        return (
          <button
            key={tab}
            id={`workspace-tab-${tab}`}
            ref={(el) => {
              buttonRefs.current[tab] = el;
            }}
            type="button"
            role="tab"
            aria-selected={isActive}
            tabIndex={isActive ? 0 : -1}
            onClick={() => onChange(tab)}
            onKeyDown={(e) => handleKeyDown(e, index)}
            className={cn(
              "relative flex shrink-0 items-center gap-1.5 rounded-sm px-3 py-2.5 text-sm font-medium whitespace-nowrap outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50",
              isActive ? "text-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            {TAB_LABEL[tab]}
            {tab === "findings" && findingsCount > 0 ? (
              <span className="text-technical text-[10px] text-muted-foreground">{findingsCount}</span>
            ) : null}
            <span
              aria-hidden
              className={cn(
                "absolute inset-x-3 -bottom-px h-[1.5px] rounded-full bg-brand transition-opacity",
                isActive ? "opacity-100" : "opacity-0",
              )}
            />
          </button>
        );
      })}
    </div>
  );
}
