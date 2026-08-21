"use client";

import { SectionHeader } from "@/components/common/section-header";
import { SegmentedControl } from "@/components/common/segmented-control";
import { Switch } from "@/components/ui/switch";
import { usePreferences } from "@/hooks/use-preferences";
import { SettingRow } from "@/components/settings/setting-row";

const VIEW_OPTIONS = [
  { value: "all", label: "All" },
  { value: "focus", label: "Focus" },
  { value: "one-hop", label: "1-hop" },
] as const;

const DIRECTION_OPTIONS = [
  { value: "both", label: "Both" },
  { value: "incoming", label: "In" },
  { value: "outgoing", label: "Out" },
] as const;

export function GraphSection() {
  const { preferences, updateGraph } = usePreferences();

  return (
    <div>
      <SectionHeader
        title="Graph"
        description="Defaults for the infrastructure graph. These set the starting state of the View/Direction controls already in the graph's node inspector — they don't add a second way to control the graph."
      />

      <div className="mt-5 divide-y divide-border border-t border-border">
        <SettingRow
          label="Default view"
          description="The view mode a freshly-selected node starts in."
          control={
            <SegmentedControl
              aria-label="Default view"
              value={preferences.graph.defaultView}
              options={VIEW_OPTIONS}
              onChange={(value) => updateGraph({ defaultView: value })}
            />
          }
        />
        <SettingRow
          label="Default direction"
          description="The relationship direction a freshly-selected node starts filtered to."
          control={
            <SegmentedControl
              aria-label="Default direction"
              value={preferences.graph.defaultDirection}
              options={DIRECTION_OPTIONS}
              onChange={(value) => updateGraph({ defaultDirection: value })}
            />
          }
        />
        <SettingRow
          label="Auto-fit graph on open"
          description="Automatically frame the whole graph when an investigation's Infrastructure tab opens."
          control={
            <Switch
              checked={preferences.graph.autoFitOnOpen}
              onCheckedChange={(checked) => updateGraph({ autoFitOnOpen: checked })}
              aria-label="Auto-fit graph on open"
            />
          }
        />
        <SettingRow
          label="Show relationship provenance"
          description="Append each relationship's evidence source (e.g. “· DNS”) to its label on the graph."
          control={
            <Switch
              checked={preferences.graph.showProvenance}
              onCheckedChange={(checked) => updateGraph({ showProvenance: checked })}
              aria-label="Show relationship provenance"
            />
          }
        />
        <SettingRow
          label="Show node labels"
          description="Display each node's value/identifier directly on its card."
          control={
            <Switch
              checked={preferences.graph.showNodeLabels}
              onCheckedChange={(checked) => updateGraph({ showNodeLabels: checked })}
              aria-label="Show node labels"
            />
          }
        />
      </div>
    </div>
  );
}
