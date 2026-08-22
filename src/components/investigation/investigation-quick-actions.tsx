"use client";

import { useState } from "react";
import { Check, Copy, FileText, GitCompareArrows, ListChecks, Locate, RotateCcw, Zap } from "lucide-react";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { copyToClipboard } from "@/hooks/use-copy-to-clipboard";
import { buildInvestigationSummaryText } from "@/lib/investigation-summary";
import { cn } from "@/lib/utils";
import { InvestigationResult } from "@/types/investigation";

interface QuickActionsMenuProps {
  investigation: InvestigationResult;
  onReinvestigate?: () => void;
  onGenerateReport?: () => void;
  onCompare?: () => void;
  /** Switches to Infrastructure and focuses the subject domain node — omitted (item hidden) if the graph has no subject node to focus. */
  onFocusTargetInGraph?: () => void;
}

interface QuickAction {
  id: string;
  label: string;
  icon: typeof Copy;
  /** Copy actions resolve to `true`/`false` so the menu can show a real "Copied" confirmation; navigation actions resolve to nothing. */
  run: () => void | Promise<boolean>;
}

/**
 * A single, consistent place to find every common investigation action —
 * several of these duplicate an existing header button (Re-investigate,
 * Compare, Generate report) on purpose, so there's one menu with everything
 * rather than analysts needing to remember which action lives where. Every
 * action calls the exact same handler/utility the rest of the app already
 * uses — nothing here re-implements copy, re-investigation, or navigation.
 */
export function QuickActionsMenu({
  investigation,
  onReinvestigate,
  onGenerateReport,
  onCompare,
  onFocusTargetInGraph,
}: QuickActionsMenuProps) {
  const [open, setOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const actions: QuickAction[] = [
    { id: "copy-target", label: "Copy target", icon: Copy, run: () => copyToClipboard(investigation.url) },
    { id: "copy-id", label: "Copy investigation ID", icon: Copy, run: () => copyToClipboard(investigation.id) },
    {
      id: "copy-summary",
      label: "Copy investigation summary",
      icon: ListChecks,
      run: () => copyToClipboard(buildInvestigationSummaryText(investigation)),
    },
    ...(onFocusTargetInGraph
      ? [{ id: "focus-target", label: "Focus target in graph", icon: Locate, run: () => onFocusTargetInGraph() }]
      : []),
    ...(onReinvestigate ? [{ id: "reinvestigate", label: "Re-investigate", icon: RotateCcw, run: () => onReinvestigate() }] : []),
    ...(onCompare ? [{ id: "compare", label: "Compare", icon: GitCompareArrows, run: () => onCompare() }] : []),
    ...(onGenerateReport
      ? [{ id: "generate-report", label: "Generate report", icon: FileText, run: () => onGenerateReport() }]
      : []),
  ];

  async function handleSelect(action: QuickAction) {
    const result = await action.run();
    if (result === true) {
      setCopiedId(action.id);
      setTimeout(() => setCopiedId((current) => (current === action.id ? null : current)), 1500);
    } else {
      setOpen(false);
    }
  }

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border bg-background px-2.5 text-sm font-medium text-foreground outline-none transition-colors hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <Zap className="size-3.5" aria-hidden />
          Quick actions
        </button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-60 p-1">
        {actions.map((action) => {
          const Icon = copiedId === action.id ? Check : action.icon;
          return (
            <button
              key={action.id}
              type="button"
              onClick={() => void handleSelect(action)}
              className={cn(
                "flex w-full items-center gap-2 rounded-sm px-2.5 py-1.5 text-left text-sm outline-none transition-colors hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/50",
                copiedId === action.id ? "text-emerald-600 dark:text-emerald-400" : "text-foreground",
              )}
            >
              <Icon className="size-3.5 shrink-0" aria-hidden />
              {copiedId === action.id ? "Copied" : action.label}
            </button>
          );
        })}
      </PopoverContent>
    </Popover>
  );
}
