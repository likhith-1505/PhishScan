"use client";

import { SectionHeader } from "@/components/common/section-header";
import { SegmentedControl } from "@/components/common/segmented-control";
import { usePreferences } from "@/hooks/use-preferences";
import { SettingRow } from "@/components/settings/setting-row";

const POST_GENERATION_OPTIONS = [
  { value: "open-preview", label: "Open preview" },
  { value: "stay", label: "Stay in investigation" },
] as const;

const SORT_OPTIONS = [
  { value: "newest", label: "Newest" },
  { value: "oldest", label: "Oldest" },
  { value: "risk", label: "Highest risk" },
  { value: "findings", label: "Most findings" },
] as const;

export function ReportsSection() {
  const { preferences, updateReports } = usePreferences();

  return (
    <div>
      <SectionHeader title="Reports" description="Report generation and the reports library." />

      <div className="mt-5 divide-y divide-border border-t border-border">
        <SettingRow
          label="Default format"
          description="The only report format this build produces."
          control={<span className="text-sm text-muted-foreground">PDF</span>}
        />
        <SettingRow
          label="After generating a report"
          description="Where you land once a report finishes generating."
          control={
            <SegmentedControl
              aria-label="After generating a report"
              value={preferences.reports.postGenerationBehavior}
              options={POST_GENERATION_OPTIONS}
              onChange={(value) => updateReports({ postGenerationBehavior: value })}
            />
          }
        />
        <SettingRow
          label="Report library default sort"
          description="The initial sort order for the reports library."
          control={
            <SegmentedControl
              aria-label="Report library default sort"
              value={preferences.reports.librarySort}
              options={SORT_OPTIONS}
              onChange={(value) => updateReports({ librarySort: value })}
            />
          }
        />
      </div>
    </div>
  );
}
