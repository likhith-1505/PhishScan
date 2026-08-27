"use client";

import { useMemo } from "react";
import { ClipboardCheck, Database, FlaskConical, Layers, ShieldHalf, Waypoints } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { EmptyState } from "@/components/common/empty-state";
import { ProviderStatus } from "@/components/common/provider-status";
import { Notice } from "@/components/common/notice";
import {
  allEvidence,
  evidenceCounts,
  findingSupportMatrix,
  graphContextLabel,
  providerAvailability,
} from "@/lib/evidence-view";
import { sourceLabel } from "@/lib/evidence-source";
import { formatPercent } from "@/lib/format";
import { InvestigationResult } from "@/types/investigation";
import { ModelStatus } from "@/types/investigation-enums";

interface AssessmentTabProps {
  investigation: InvestigationResult;
}

function MetricTile({ label, value, hint }: { label: string; value: React.ReactNode; hint?: string }) {
  return (
    <div className="rounded-md border border-border px-4 py-3">
      <p className="text-metadata">{label}</p>
      <p className="text-technical mt-1 text-xl text-foreground">{value}</p>
      {hint ? <p className="mt-0.5 text-[11px] text-muted-foreground">{hint}</p> : null}
    </div>
  );
}

/**
 * A structured, analyst-facing view over data this investigation already
 * produced — evidence counts, provider availability, the finding support
 * matrix, graph context. NOT a new ML risk engine: nothing on this tab is
 * computed by the frontend as a score. Where the spec calls for a value
 * this build genuinely doesn't have yet (a validated hybrid detector), it
 * says so plainly instead of inventing one.
 */
export function AssessmentTab({ investigation }: AssessmentTabProps) {
  const evidence = useMemo(() => allEvidence(investigation), [investigation]);
  const counts = useMemo(() => evidenceCounts(investigation), [investigation]);
  const providers = useMemo(() => providerAvailability(investigation.diagnostics), [investigation.diagnostics]);
  const supportMatrix = useMemo(() => findingSupportMatrix(investigation), [investigation]);
  const isExperimental = investigation.modelStatus === ModelStatus.Experimental;
  const graph = investigation.infrastructureGraph;

  return (
    <div className="space-y-5">
      <Card className="p-6">
        <SectionHeader
          title="Assessment state"
          description="What kind of assessment produced this investigation's verdict."
          icon={<FlaskConical className="size-4" aria-hidden />}
        />
        <Notice
          icon={<FlaskConical className="size-4" aria-hidden />}
          tone={isExperimental ? "warning" : "success"}
          title={isExperimental ? "Experimental" : "Production"}
        >
          {isExperimental
            ? "The verdict, risk score and signal strengths come from deterministic heuristics, not a trained or validated detector. A validated hybrid detector is a later milestone."
            : "This investigation was produced by a validated production assessment."}
        </Notice>
        <p className="mt-4 text-xs leading-relaxed text-muted-foreground">
          The Evidence &amp; Assessment Center does not independently infer maliciousness; it organizes and exposes
          structured investigation evidence.
        </p>
      </Card>

      <Card className="p-6">
        <SectionHeader
          title="Investigation summary"
          description="Real counts from this investigation's own structured data — never an aggregate risk score."
          icon={<Layers className="size-4" aria-hidden />}
        />
        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <MetricTile label="Observed evidence" value={evidence.length} />
          <MetricTile label="Findings" value={investigation.findings.length} />
          <MetricTile label="Infrastructure" value={`${graph.nodes.length} / ${graph.edges.length}`} hint="Nodes / relationships" />
          <MetricTile label="Graph context" value={graphContextLabel(investigation.graphContextStrength)} />
        </div>
      </Card>

      <Card className="p-6">
        <SectionHeader
          title="Evidence coverage"
          description="How much corroborating evidence was actually available for this investigation."
          icon={<Database className="size-4" aria-hidden />}
        />
        <div className="mt-4 flex items-center gap-3">
          <p className="text-technical text-3xl text-foreground">{formatPercent(investigation.evidenceCoverage)}</p>
          <p className="max-w-md text-xs text-muted-foreground">
            The share of enrichment sources that returned usable data for this investigation. Component-level
            availability below shows exactly which sources succeeded.
          </p>
        </div>
        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
          {providers.map((p) => (
            <div key={p.provider} className="rounded-md border border-border px-3 py-2.5">
              <p className="text-[11px] font-medium tracking-wide text-muted-foreground uppercase">{p.label}</p>
              <ProviderStatus state={p.state} label={p.label} variant="text" className="mt-1" />
              {p.detail ? <p className="mt-0.5 text-[11px] text-muted-foreground">{p.detail}</p> : null}
              {typeof p.durationMs === "number" ? (
                <p className="text-technical mt-0.5 text-[11px] text-muted-foreground">{p.durationMs.toFixed(0)} ms</p>
              ) : null}
            </div>
          ))}
        </div>
      </Card>

      <Card className="p-6">
        <SectionHeader
          title="Evidence counts"
          description={`${counts.total} evidence item${counts.total === 1 ? "" : "s"}, by source.`}
          icon={<Waypoints className="size-4" aria-hidden />}
        />
        {counts.bySource.length === 0 ? (
          <div className="mt-4">
            <EmptyState variant="inline" title="No evidence" description="This investigation did not produce any structured evidence." />
          </div>
        ) : (
          <dl className="mt-4 divide-y divide-border">
            {counts.bySource.map((s) => (
              <div key={s.source} className="flex items-center justify-between gap-4 py-2">
                <dt className="text-sm text-foreground">{s.label}</dt>
                <dd className="text-technical text-sm text-muted-foreground">{s.count}</dd>
              </div>
            ))}
          </dl>
        )}
      </Card>

      <Card className="p-6">
        <SectionHeader
          title="Finding support matrix"
          description="Which evidence supports each finding — generated only from real finding/evidence relationships."
          icon={<ShieldHalf className="size-4" aria-hidden />}
        />
        <div className="mt-4 space-y-4">
          {supportMatrix.map((row) => (
            <div key={row.finding.id} className="rounded-md border border-border p-3.5">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px] tracking-wide text-muted-foreground">{row.finding.id}</span>
                <p className="text-sm font-medium text-foreground">{row.finding.title}</p>
              </div>
              <ul className="mt-2 space-y-1">
                {row.supportedBy.map((item, i) => (
                  <li key={i} className="flex items-center gap-1.5 text-xs text-muted-foreground">
                    <ClipboardCheck className="size-3 shrink-0" aria-hidden />
                    {item.label}
                    {item.source ? <span className="text-muted-foreground/70"> · {sourceLabel(item.source)}</span> : null}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
