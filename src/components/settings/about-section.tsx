"use client";

import { useMutation } from "@tanstack/react-query";
import { CheckCircle2, HelpCircle, RefreshCw, XCircle } from "lucide-react";
import { SectionHeader } from "@/components/common/section-header";
import { Button } from "@/components/ui/button";
import { InlineSpinner } from "@/components/common/loading-state";
import { CopyButton } from "@/components/common/copy-button";
import { SettingRow } from "@/components/settings/setting-row";
import { checkBackendHealth, BackendHealthResult } from "@/lib/backend-status";
import { APP_CREATOR, APP_NAME, APP_ORG, APP_TAGLINE, APP_VERSION } from "@/lib/app-info";

function BackendStatusValue({ result }: { result: BackendHealthResult | undefined }) {
  if (!result) {
    return <span className="text-xs text-muted-foreground italic">Not checked yet</span>;
  }
  if (result.kind === "not-configured") {
    return <span className="text-xs text-muted-foreground">Not applicable — running the local mock service</span>;
  }
  if (result.kind === "operational") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
        <CheckCircle2 className="size-3.5" aria-hidden />
        Operational
      </span>
    );
  }
  if (result.kind === "malformed") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-600 dark:text-amber-400">
        <HelpCircle className="size-3.5" aria-hidden />
        Unexpected response
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-destructive">
      <XCircle className="size-3.5" aria-hidden />
      Unavailable
    </span>
  );
}

/**
 * A technical product-info panel — distinct from the marketing `/about`
 * page. Every value here is either a real constant, a real backend
 * response, or an honest "Not available" — see `lib/backend-status.ts`'s
 * doc comment for what's deliberately left out (enrichment-mode status,
 * external links) and why.
 */
export function AboutSection() {
  const { mutate, data, isPending } = useMutation({ mutationFn: () => checkBackendHealth() });

  return (
    <div>
      <SectionHeader title="About" description="Product, version, and backend status information." />

      <div className="mt-5 divide-y divide-border border-t border-border">
        <SettingRow
          label="Product"
          description={APP_TAGLINE}
          control={
            <p className="text-sm font-medium text-foreground">
              {APP_NAME} / by {APP_ORG} / Created by {APP_CREATOR}
            </p>
          }
        />
        <SettingRow
          label="Application version"
          control={
            <span className="flex items-center gap-1">
              <span className="text-technical text-xs">{APP_VERSION}</span>
              <CopyButton value={APP_VERSION} label="application version" />
            </span>
          }
        />
        <SettingRow
          label="Model status"
          description="Risk score, model confidence, and semantic/infrastructure signal strengths come from a development-build model, not a production phishing classifier. Infrastructure evidence itself is gathered independently and can be real."
          control={<span className="text-xs font-medium text-muted-foreground uppercase">Experimental</span>}
        />
        <SettingRow
          label="Backend"
          description="Checked only when you ask — never automatically."
          control={
            <div className="flex items-center gap-3">
              <BackendStatusValue result={data} />
              <Button variant="outline" size="xs" className="gap-1" onClick={() => mutate()} disabled={isPending}>
                {isPending ? <InlineSpinner /> : <RefreshCw className="size-3" aria-hidden />}
                Check again
              </Button>
            </div>
          }
        />
        {data?.kind === "operational" ? (
          <>
            <SettingRow
              label="Environment"
              control={<span className="text-technical text-xs">{data.environment}</span>}
            />
            <SettingRow
              label="API version"
              control={
                <span className="flex items-center gap-1">
                  <span className="text-technical text-xs">{data.version}</span>
                  <CopyButton value={data.version} label="API version" />
                </span>
              }
            />
          </>
        ) : null}
      </div>
    </div>
  );
}
