"use client";

import { useId, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronsUpDown, Cpu } from "lucide-react";
import { SectionHeader } from "@/components/common/section-header";
import { Divider } from "@/components/common/divider";
import { cn } from "@/lib/utils";
import { InvestigationDiagnostics } from "@/types/investigation";

const PROVIDER_LABEL: Record<string, string> = {
  dns: "DNS",
  rdap: "RDAP",
  certificate_transparency: "Certificate transparency",
  asn: "ASN",
};

interface DiagnosticsPanelProps {
  diagnostics: InvestigationDiagnostics;
}

/**
 * A collapsible technical view — real, measured timing only (see
 * `backend/src/domain/investigation/diagnostics.py`). Distinguishes
 * enrichment latency (per-provider, real) from model latency (honestly
 * "Not deployed" — no real detection model is wired into this build) and
 * total investigation latency, so nothing here implies the current total
 * represents a future, fused detector's latency.
 */
export function DiagnosticsPanel({ diagnostics }: DiagnosticsPanelProps) {
  const [expanded, setExpanded] = useState(false);
  const panelId = useId();

  return (
    <div className="rounded-md border border-border bg-card p-6">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        aria-controls={panelId}
        className="group flex w-full items-start justify-between gap-4 text-left"
      >
        <SectionHeader
          title="Diagnostics"
          description="Real, measured timing and provider status for this investigation."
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
              {diagnostics.providers.map((provider) => (
                <div key={provider.provider} className="flex items-center justify-between gap-4 py-2">
                  <dt className="flex items-center gap-2 text-sm text-foreground">
                    <span
                      aria-hidden
                      className={cn("size-1.5 rounded-full", provider.success ? "bg-emerald-500" : "bg-red-500")}
                    />
                    {PROVIDER_LABEL[provider.provider] ?? provider.provider}
                  </dt>
                  <dd className="text-technical text-sm text-foreground">{provider.durationMs.toFixed(1)} ms</dd>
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
