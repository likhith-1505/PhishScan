"use client";

import { useTheme } from "next-themes";
import { RotateCcw, Trash2 } from "lucide-react";
import { SectionHeader } from "@/components/common/section-header";
import { SegmentedControl } from "@/components/common/segmented-control";
import { Switch } from "@/components/ui/switch";
import { Button } from "@/components/ui/button";
import { ConfirmDialog, useConfirmDialog } from "@/components/common/confirm-dialog";
import { useMounted } from "@/hooks/use-mounted";
import { usePreferences } from "@/hooks/use-preferences";
import { SettingRow } from "@/components/settings/setting-row";

const THEME_OPTIONS = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
] as const;

const LANDING_OPTIONS = [
  { value: "new-investigation", label: "New investigation" },
  { value: "history", label: "Investigation history" },
] as const;

const DENSITY_OPTIONS = [
  { value: "comfortable", label: "Comfortable" },
  { value: "compact", label: "Compact" },
] as const;

const SHORTCUTS: { keys: string; description: string }[] = [
  { keys: "⌘/Ctrl K", description: "Open the command palette" },
  { keys: "N", description: "Start a new investigation" },
  { keys: "G", description: "Jump to the infrastructure graph (in an open investigation)" },
  { keys: "R", description: "Go to the report tab (in an open investigation)" },
  { keys: "/", description: "Focus the nearest search field" },
  { keys: "Esc", description: "Close the open dialog, popover, or palette" },
];

export function GeneralSection() {
  const mounted = useMounted();
  const { theme, setTheme } = useTheme();
  const { preferences, updateGeneral, resetPreferences, clearLocalData } = usePreferences();
  const resetDialog = useConfirmDialog();
  const clearDialog = useConfirmDialog();

  return (
    <div>
      <SectionHeader
        title="General"
        description="Theme, landing behavior, and this device's local preferences."
      />

      <div className="mt-5 divide-y divide-border border-t border-border">
        <SettingRow
          label="Theme"
          description="Follows the same theme system used by the toggle in the header."
          control={
            <SegmentedControl
              aria-label="Theme"
              value={mounted ? (theme ?? "system") : "system"}
              options={THEME_OPTIONS}
              onChange={(value) => setTheme(value)}
            />
          }
        />
        <SettingRow
          label="Default landing behavior"
          description="Where the Investigate page draws attention when it opens with nothing in progress."
          control={
            <SegmentedControl
              aria-label="Default landing behavior"
              value={preferences.general.landingBehavior}
              options={LANDING_OPTIONS}
              onChange={(value) => updateGeneral({ landingBehavior: value })}
            />
          }
        />
        <SettingRow
          label="Auto-focus the URL field"
          description="Focus the target URL input as soon as the Investigate page loads."
          control={
            <Switch
              checked={preferences.general.autoFocusUrlInput}
              onCheckedChange={(checked) => updateGeneral({ autoFocusUrlInput: checked })}
              aria-label="Auto-focus the URL field"
            />
          }
        />
        <SettingRow
          label="Remember last input"
          description="Pre-fill the URL field with the last one you typed, even if you never submitted it."
          control={
            <Switch
              checked={preferences.general.rememberLastUrlInput}
              onCheckedChange={(checked) =>
                updateGeneral({ rememberLastUrlInput: checked, lastUrlInput: checked ? preferences.general.lastUrlInput : "" })
              }
              aria-label="Remember last input"
            />
          }
        />
        <SettingRow
          label="Density"
          description="Compact tightens card padding across the app. List-row spacing outside cards is unaffected."
          control={
            <SegmentedControl
              aria-label="Density"
              value={preferences.general.density}
              options={DENSITY_OPTIONS}
              onChange={(value) => updateGeneral({ density: value })}
            />
          }
        />
      </div>

      <div className="mt-8 border-t border-border pt-6">
        <p className="text-metadata">Data on this device</p>
        <div className="mt-3 flex flex-wrap gap-2.5">
          <Button variant="outline" size="sm" className="gap-1.5" onClick={resetDialog.requestConfirm}>
            <RotateCcw className="size-3.5" aria-hidden />
            Reset preferences
          </Button>
          <Button variant="destructive" size="sm" className="gap-1.5" onClick={clearDialog.requestConfirm}>
            <Trash2 className="size-3.5" aria-hidden />
            Clear local application data
          </Button>
        </div>
      </div>

      <div className="mt-8 border-t border-border pt-6">
        <details className="group">
          <summary className="cursor-pointer text-sm font-medium text-foreground select-none">Keyboard shortcuts</summary>
          <dl className="mt-3 space-y-2">
            {SHORTCUTS.map((shortcut) => (
              <div key={shortcut.keys} className="flex items-center gap-3 text-sm">
                <dt className="text-technical shrink-0 rounded-sm border border-border bg-muted px-1.5 py-0.5 text-xs">
                  {shortcut.keys}
                </dt>
                <dd className="text-muted-foreground">{shortcut.description}</dd>
              </div>
            ))}
          </dl>
        </details>
      </div>

      <ConfirmDialog
        open={resetDialog.open}
        onOpenChange={resetDialog.onOpenChange}
        title="Reset preferences?"
        description="Every setting on this page — including theme — returns to its default (System). Your investigations and reports are unaffected; they live on the backend, not in these preferences."
        confirmLabel="Reset preferences"
        onConfirm={() => {
          resetPreferences();
          setTheme("system");
        }}
      />
      <ConfirmDialog
        open={clearDialog.open}
        onOpenChange={clearDialog.onOpenChange}
        title="Clear local application data?"
        description="This removes everything PhishScan stores in this browser: your theme choice, density, default tabs, graph and report defaults, and the remembered URL input. Investigations and reports are stored on the backend and are not affected."
        confirmLabel="Clear data"
        tone="destructive"
        onConfirm={() => {
          clearLocalData();
          setTheme("system");
        }}
      />
    </div>
  );
}
