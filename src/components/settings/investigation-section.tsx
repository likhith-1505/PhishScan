"use client";

import { SectionHeader } from "@/components/common/section-header";
import { SegmentedControl } from "@/components/common/segmented-control";
import { usePreferences } from "@/hooks/use-preferences";
import { SettingRow } from "@/components/settings/setting-row";

const POST_TAB_OPTIONS = [
  { value: "overview", label: "Overview" },
  { value: "findings", label: "Findings" },
  { value: "infrastructure", label: "Infrastructure" },
] as const;

const REINVESTIGATE_OPTIONS = [
  { value: "confirm", label: "Always confirm" },
  { value: "immediate", label: "Start immediately" },
] as const;

const SORT_OPTIONS = [
  { value: "newest", label: "Newest" },
  { value: "oldest", label: "Oldest" },
  { value: "risk", label: "Highest risk" },
  { value: "findings", label: "Most findings" },
] as const;

export function InvestigationSection() {
  const { preferences, updateInvestigation } = usePreferences();

  return (
    <div>
      <SectionHeader
        title="Investigation"
        description="What happens as an investigation completes, re-runs, or is browsed in history."
      />

      <div className="mt-5 divide-y divide-border border-t border-border">
        <SettingRow
          label="Default tab after completion"
          description="Which tab a newly-completed investigation opens on."
          control={
            <SegmentedControl
              aria-label="Default tab after completion"
              value={preferences.investigation.postInvestigationTab}
              options={POST_TAB_OPTIONS}
              onChange={(value) => updateInvestigation({ postInvestigationTab: value })}
            />
          }
        />
        <SettingRow
          label="Re-investigation behavior"
          description="Whether re-investigating a target asks for confirmation first."
          control={
            <SegmentedControl
              aria-label="Re-investigation behavior"
              value={preferences.investigation.reinvestigationBehavior}
              options={REINVESTIGATE_OPTIONS}
              onChange={(value) => updateInvestigation({ reinvestigationBehavior: value })}
            />
          }
        />
        <SettingRow
          label="History default sort"
          description="The initial sort order for the investigation history table."
          control={
            <SegmentedControl
              aria-label="History default sort"
              value={preferences.investigation.historySort}
              options={SORT_OPTIONS}
              onChange={(value) => updateInvestigation({ historySort: value })}
            />
          }
        />
      </div>
    </div>
  );
}
