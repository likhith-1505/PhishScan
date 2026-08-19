"use client";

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

const TAB_LABEL: Record<InvestigationTab, string> = {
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
 */
export function InvestigationTabBar({ active, onChange, findingsCount }: InvestigationTabBarProps) {
  return (
    <div role="tablist" aria-label="Investigation sections" className="flex items-center gap-1 border-b border-border">
      {INVESTIGATION_TABS.map((tab) => {
        const isActive = tab === active;
        return (
          <button
            key={tab}
            type="button"
            role="tab"
            aria-selected={isActive}
            onClick={() => onChange(tab)}
            className={cn(
              "relative flex items-center gap-1.5 px-3 py-2.5 text-sm font-medium transition-colors",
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
