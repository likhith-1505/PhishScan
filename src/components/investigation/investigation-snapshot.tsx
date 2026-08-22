"use client";

import { useMemo } from "react";
import { useReportsList } from "@/hooks/use-investigation";
import { graphSourceCount } from "@/lib/graph-relationships";
import { InvestigationResult } from "@/types/investigation";

interface SnapshotStat {
  label: string;
  value: string;
}

function Stat({ label, value }: SnapshotStat) {
  return (
    <div className="min-w-[8rem] flex-1 px-4 py-3 first:pl-0">
      <span className="text-metadata block">{label}</span>
      <span className="text-numeric mt-1.5 block text-xl font-medium text-foreground">{value}</span>
    </div>
  );
}

/**
 * A compact, dense readout of counts the header's identity/verdict block
 * deliberately doesn't repeat — infrastructure size, finding count, evidence
 * source count, and whether a report already exists for this investigation.
 * Every value is read directly from already-fetched state; nothing here is
 * computed by a model or estimated. Report status reuses `useReportsList`,
 * the exact same query `ReportTab` already runs to answer "does a report
 * exist for this investigation" — not a second source of truth for it.
 */
export function InvestigationSnapshot({ investigation }: { investigation: InvestigationResult }) {
  const { data: reports, isPending } = useReportsList();
  const hasReport = useMemo(() => reports?.some((r) => r.investigationId === investigation.id) ?? false, [reports, investigation.id]);
  const sourceCount = useMemo(() => graphSourceCount(investigation.infrastructureGraph), [investigation.infrastructureGraph]);

  const stats: SnapshotStat[] = [
    { label: "Infrastructure nodes", value: String(investigation.infrastructureGraph.nodes.length) },
    { label: "Relationships", value: String(investigation.infrastructureGraph.edges.length) },
    { label: "Findings", value: String(investigation.findings.length) },
    { label: "Evidence sources", value: String(sourceCount) },
    { label: "Report", value: isPending ? "Checking…" : hasReport ? "Generated" : "Not generated" },
  ];

  return (
    <div className="flex flex-wrap divide-x divide-border rounded-xl border border-border bg-surface-1/50">
      {stats.map((stat) => (
        <Stat key={stat.label} {...stat} />
      ))}
    </div>
  );
}
