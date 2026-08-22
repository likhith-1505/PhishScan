"use client";

import { useId, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronsUpDown, Cpu } from "lucide-react";
import { SectionHeader } from "@/components/common/section-header";
import { Divider } from "@/components/common/divider";
import { ProviderStatus } from "@/components/common/provider-status";
import { providerAvailability } from "@/lib/evidence-view";
import { NOT_AVAILABLE } from "@/lib/format";
import { cn } from "@/lib/utils";
import { EnrichmentProvenance, InvestigationDiagnostics } from "@/types/investigation";

interface DiagnosticsPanelProps {
  diagnostics: InvestigationDiagnostics;
  /** Whether this investigation's enrichment was fabricated — see `InvestigationResult.enrichmentProvenance`. */
  enrichmentProvenance: EnrichmentProvenance;
}

/**
 * A collapsible technical view — real, measured timing only (see
 * `backend/src/domain/investigation/diagnostics.py`). Distinguishes
 * enrichment latency (per-provider, real) from model latency (honestly
 * "Not deployed" — no real detection model is wired into this build) and
 * total investigation latency, so nothing here implies the current total
 * represents a future, fused detector's latency.
 */
export function DiagnosticsPanel({ diagnostics, enrichmentProvenance }: DiagnosticsPanelProps) {
  const [expanded, setExpanded] = useState(false);
  const panelId = useId();
  const simulated = enrichmentProvenance === EnrichmentProvenance.Simulated;
  const providers = providerAvailability(diagnostics);

  return (
    <div className="rounded-lg border border-border bg-surface-1 p-6">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        aria-controls={panelId}
        className="group flex w-full items-start justify-between gap-4 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        <SectionHeader
          title="Diagnostics"
          description={
            // The timings below are genuinely measured either way — they are
            // what `EnrichmentService` recorded for this run. What changes is
            // what those calls *were*: in simulated mode nothing left the
            // process, so sub-millisecond figures describe a function call,
            // not a provider round-trip. Describing them as provider latency
            // regardless was the one place this panel implied live collection
            // that had not happened.
            simulated
              ? "Measured timing for this run. No provider was contacted — these are simulated lookups."
              : "Real, measured timing and provider status for this investigation."
          }
          icon={<Cpu className="size-4" aria-hidden />}
        />
        <ChevronsUpDown
          className={cn(
            "mt-1 size-4 shrink-0 text-muted-foreground transition-colors duration-150 group-hover:text-foreground",
            expanded && "text-foreground",
          )}
          aria-hidden
        />
      </button>

      <AnimatePresence initial={false}>
        {expanded ? (
          <motion.div
            id={panelId}
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.2, ease: "easeOut" }}
            className="overflow-hidden"
          >
            <Divider className="my-5" />

            <p className="text-metadata">Enrichment latency</p>
            <dl className="mt-2 divide-y divide-border">
              {providers.map((provider) => (
                <div key={provider.provider} className="flex items-center justify-between gap-4 py-2">
                  <dt className="min-w-0">
                    <ProviderStatus
                      state={provider.state}
                      label={provider.label}
                      labelClassName="text-sm text-foreground"
                    />
                    {/* What happened, in the provider's own terms: "12 records",
                        "No records returned", "Service unavailable". Latency
                        alone cannot distinguish a lookup that found nothing
                        from one that never completed. */}
                    {provider.detail ? (
                      <p className="mt-0.5 pl-3 text-[11px] text-muted-foreground">{provider.detail}</p>
                    ) : null}
                  </dt>
                  <dd className="text-technical shrink-0 text-sm text-foreground">
                    {provider.durationMs?.toFixed(1) ?? NOT_AVAILABLE} ms
                  </dd>
                </div>
              ))}
              <div className="flex items-center justify-between gap-4 py-2">
                <dt className="text-sm text-foreground">Graph construction</dt>
                <dd className="text-technical text-sm text-foreground">
                  {diagnostics.graphConstructionDurationMs.toFixed(1)} ms
                </dd>
              </div>
            </dl>

            <p className="text-metadata mt-5">Model latency</p>
            <dl className="mt-2 divide-y divide-border">
              <div className="flex items-center justify-between gap-4 py-2">
                <dt className="text-sm text-foreground">Detection model</dt>
                <dd className="text-technical text-sm text-muted-foreground italic">
                  {diagnostics.modelLatencyStatus === "not_deployed" ? "Not deployed" : diagnostics.modelLatencyStatus}
                </dd>
              </div>
            </dl>

            <p className="text-metadata mt-5">Total investigation latency</p>
            <dl className="mt-2 divide-y divide-border">
              <div className="flex items-center justify-between gap-4 py-2">
                <dt className="text-sm text-foreground">End-to-end</dt>
                <dd className="text-technical text-sm font-medium text-foreground">
                  {diagnostics.totalDurationMs.toFixed(1)} ms
                </dd>
              </div>
            </dl>
            <p className="mt-2 text-xs text-muted-foreground">
              Total latency reflects enrichment and graph construction only — it does not represent a future fused
              detector&rsquo;s latency, which is not yet deployed.
            </p>

            <p className="text-metadata mt-5">Graph</p>
            <dl className="mt-2 grid grid-cols-2 gap-3">
              <div>
                <dt className="text-[11px] text-muted-foreground uppercase">Nodes</dt>
                <dd className="text-technical text-sm text-foreground">{diagnostics.graphNodeCount}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-muted-foreground uppercase">Edges</dt>
                <dd className="text-technical text-sm text-foreground">{diagnostics.graphEdgeCount}</dd>
              </div>
            </dl>
          </motion.div>
        ) : null}
      </AnimatePresence>
    </div>
  );
}
