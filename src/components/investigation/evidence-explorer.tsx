"use client";

import { useMemo, useRef, useState } from "react";
import { Search, SlidersHorizontal } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { EmptyState } from "@/components/common/empty-state";
import { EvidenceList, EvidenceNavigationTarget } from "@/components/investigation/evidence-list";
import { allEvidence, EvidenceWithFinding } from "@/lib/evidence-view";
import { sourceLabel } from "@/lib/evidence-source";
import { useSlashToFocus } from "@/hooks/use-slash-to-focus";
import { cn } from "@/lib/utils";
import { InvestigationResult } from "@/types/investigation";

const SOURCE_FILTERS: { value: string; label: string }[] = [
  { value: "all", label: "All" },
  { value: "dns", label: "DNS" },
  { value: "rdap", label: "RDAP" },
  { value: "certificate_transparency", label: "Certificate Transparency" },
  { value: "asn", label: "ASN" },
  { value: "target", label: "Target" },
  { value: "derived-from-observation", label: "Derived" },
];

function matchesQuery(item: EvidenceWithFinding, query: string): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    item.evidence.value.toLowerCase().includes(q) ||
    item.evidence.label.toLowerCase().includes(q) ||
    item.evidence.type.toLowerCase().includes(q) ||
    (item.evidence.source ?? "").toLowerCase().includes(q) ||
    item.findingId.toLowerCase().includes(q)
  );
}

interface EvidenceExplorerProps {
  investigation: InvestigationResult;
  onNavigateToEntity?: (target: EvidenceNavigationTarget) => void;
}

/**
 * §15/§16 of the Evidence & Assessment Center: every evidence item, across
 * every finding, in one flat filterable/searchable list — client-side only,
 * over data the investigation already returned. Grouped by finding so
 * "which finding does this support" (§6) stays visible even in the flat
 * view.
 */
export function EvidenceExplorer({ investigation, onNavigateToEntity }: EvidenceExplorerProps) {
  const [query, setQuery] = useState("");
  const [sourceFilter, setSourceFilter] = useState("all");
  const searchRef = useRef<HTMLInputElement>(null);
  useSlashToFocus(searchRef);

  const items = useMemo(() => allEvidence(investigation), [investigation]);
  const filtered = useMemo(
    () =>
      items.filter(
        (item) =>
          matchesQuery(item, query) && (sourceFilter === "all" || item.evidence.source === sourceFilter),
      ),
    [items, query, sourceFilter],
  );
  const groupedByFinding = useMemo(() => {
    const groups = new Map<string, { findingId: string; findingTitle: string; items: EvidenceWithFinding[] }>();
    for (const item of filtered) {
      const existing = groups.get(item.findingId);
      if (existing) existing.items.push(item);
      else groups.set(item.findingId, { findingId: item.findingId, findingTitle: item.findingTitle, items: [item] });
    }
    return [...groups.values()];
  }, [filtered]);

  return (
    <Card className="p-6">
      <SectionHeader
        title="Evidence explorer"
        description={`${items.length} evidence item${items.length === 1 ? "" : "s"} across ${investigation.findings.length} finding(s).`}
        icon={<SlidersHorizontal className="size-4" aria-hidden />}
      />

      <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground/60" aria-hidden />
          <input
            ref={searchRef}
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Search evidence by domain, IP, ASN, certificate ID, finding ID, or source"
            placeholder="Search evidence…"
            className="h-8 w-full rounded-sm border border-border bg-card pr-2 pl-8 text-xs text-foreground placeholder:text-muted-foreground/70 focus-visible:border-brand/40 focus-visible:outline-none"
          />
        </div>
        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter evidence by source">
          {SOURCE_FILTERS.map((f) => (
            <button
              key={f.value}
              type="button"
              onClick={() => setSourceFilter(f.value)}
              aria-pressed={sourceFilter === f.value}
              className={cn(
                "rounded-sm border px-2 py-1 text-[11px] font-medium transition-colors",
                sourceFilter === f.value
                  ? "border-brand/40 bg-brand/15 text-brand"
                  : "border-border text-muted-foreground hover:text-foreground",
              )}
            >
              {f.value === "all" ? f.label : sourceLabel(f.value)}
            </button>
          ))}
        </div>
      </div>

      <div className="mt-5 space-y-5">
        {groupedByFinding.length === 0 ? (
          <EmptyState variant="inline" title="No matching evidence" description="Try a different search term or source filter." />
        ) : (
          groupedByFinding.map((group) => (
            <div key={group.findingId}>
              <p className="text-metadata">
                {group.findingId} · {group.findingTitle}
              </p>
              <EvidenceList
                items={group.items.map((i) => i.evidence)}
                variant="rows"
                className="mt-1.5"
                graph={investigation.infrastructureGraph}
                onNavigateToEntity={onNavigateToEntity}
              />
            </div>
          ))
        )}
      </div>
    </Card>
  );
}
