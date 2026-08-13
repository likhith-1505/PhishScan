"use client";

import Link from "next/link";
import { ArrowRight, FileSearch, Fingerprint, Network, ShieldCheck, Waypoints } from "lucide-react";
import { UrlInputForm } from "@/components/investigation/url-input-form";
import { EXAMPLE_URLS } from "@/mocks/investigations";

const ANALYSIS_CATEGORIES = [
  { icon: Fingerprint, label: "Semantic" },
  { icon: Network, label: "Infrastructure" },
  { icon: ShieldCheck, label: "Certificates" },
  { icon: Waypoints, label: "Relationships" },
] as const;

interface InvestigationWorkspaceProps {
  onSubmit: (url: string) => void;
  isLoading?: boolean;
}

/**
 * The pre-submission state of /investigate. Deliberately not a generic
 * "empty state" placeholder — it's the workspace itself: the input, what
 * it analyzes, and a way to jump straight into a worked example.
 */
export function InvestigationWorkspace({ onSubmit, isLoading }: InvestigationWorkspaceProps) {
  return (
    <div>
      <p className="text-xs font-semibold tracking-[0.2em] text-muted-foreground uppercase">Investigations</p>
      <h1 className="mt-2 text-2xl font-semibold tracking-tight text-foreground">New investigation</h1>
      <p className="mt-1 max-w-lg text-sm text-muted-foreground">
        Submit a URL to analyze its semantics, infrastructure, and supporting evidence.
      </p>

      <div className="mt-7 max-w-2xl">
        <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Target URL</p>
        <UrlInputForm onSubmit={onSubmit} isLoading={isLoading} variant="compact" className="mt-2" />
      </div>

      <div className="mt-8 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        {ANALYSIS_CATEGORIES.map(({ icon: Icon, label }) => (
          <div key={label} className="flex items-center gap-2 rounded-md border border-border px-3 py-2.5">
            <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
            <span className="text-sm text-foreground">{label}</span>
          </div>
        ))}
      </div>

      <div className="mt-10 max-w-2xl">
        <div className="flex items-center gap-2 text-xs font-medium tracking-wide text-muted-foreground uppercase">
          <FileSearch className="size-3.5" aria-hidden />
          Example investigations
        </div>
        <div className="mt-2 divide-y divide-border rounded-md border border-border">
          {EXAMPLE_URLS.map((url) => (
            <Link
              key={url}
              href={`/investigate?url=${encodeURIComponent(url)}`}
              className="group flex items-center justify-between gap-3 px-3.5 py-2.5 transition-colors hover:bg-muted/40"
            >
              <span className="truncate font-mono text-sm text-foreground">{new URL(url).hostname}</span>
              <ArrowRight
                className="size-3.5 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5 group-hover:text-foreground"
                aria-hidden
              />
            </Link>
          ))}
        </div>
      </div>
    </div>
  );
}
