"use client";

import Link from "next/link";
import { FileText, Search, SlidersHorizontal, ArrowDownUp, Eye, Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/common/empty-state";
import { StatusBadge } from "@/components/common/status-badge";
import { InlineSpinner } from "@/components/common/loading-state";
import { RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { formatDateTime } from "@/lib/format";
import { useDownloadReport, useReportsList } from "@/hooks/use-investigation";

/**
 * The Reports library's data-bearing half — split out from `page.tsx` (a
 * server component, for the static `metadata` export) since listing real
 * generated reports needs a client-side query. Backed by the backend's
 * in-memory `ReportRepository` (or the mock service's own in-memory store)
 * — reports are session-lived, not permanently persisted; see
 * `backend/README.md`.
 */
export function ReportsLibrary() {
  const { data: reports, isPending } = useReportsList();
  const { mutate: download, isPending: isDownloading, variables: downloadingId } = useDownloadReport();

  return (
    <>
      <div className="mt-5 flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="relative flex-1 sm:max-w-xs">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground/60" aria-hidden />
          <input
            type="text"
            disabled
            placeholder="Search reports by domain or ID"
            className="h-9 w-full rounded-sm border border-border bg-muted/30 pr-3 pl-8 text-sm text-muted-foreground placeholder:text-muted-foreground/70 disabled:cursor-not-allowed"
          />
        </div>
        <Button variant="outline" size="sm" disabled className="gap-1.5 text-muted-foreground">
          <SlidersHorizontal className="size-3.5" aria-hidden />
          Filter
        </Button>
        <Button variant="outline" size="sm" disabled className="gap-1.5 text-muted-foreground">
          <ArrowDownUp className="size-3.5" aria-hidden />
          Sort
        </Button>
      </div>

      <div className="mt-4 overflow-hidden rounded-md border border-border">
        <div className="hidden grid-cols-[1fr_auto_auto_auto_auto] items-center gap-4 border-b border-border bg-muted/30 px-4 py-2 sm:grid">
          <span className="text-metadata">Target</span>
          <span className="text-metadata">Verdict</span>
          <span className="text-metadata">Findings</span>
          <span className="text-metadata">Generated</span>
          <span className="text-metadata">Report</span>
        </div>

        {isPending ? (
          <div className="flex items-center gap-2 px-4 py-6 text-sm text-muted-foreground">
            <InlineSpinner /> Loading reports…
          </div>
        ) : !reports || reports.length === 0 ? (
          <div className="px-4 py-6">
            <EmptyState
              variant="inline"
              icon={<FileText className="size-4" aria-hidden />}
              title="No reports yet"
              description="Reports are generated from a completed investigation. Run one, then generate a report from its results page."
            />
          </div>
        ) : (
          <div className="divide-y divide-border">
            {reports.map((report) => {
              const risk = RISK_CATEGORY_DISPLAY[report.verdict];
              return (
                <div
                  key={report.reportId}
                  className="grid grid-cols-2 items-center gap-2 px-4 py-3 sm:grid-cols-[1fr_auto_auto_auto_auto] sm:gap-4"
                >
                  <div className="min-w-0 sm:col-span-1">
                    <p className="text-technical truncate text-sm">{report.domain}</p>
                    <p className="text-technical text-xs text-muted-foreground">{report.reportId}</p>
                  </div>
                  <StatusBadge display={risk} size="sm" />
                  <span className="text-sm text-foreground">{report.findingsCount}</span>
                  <span className="text-xs text-muted-foreground">{formatDateTime(report.generatedAt)}</span>
                  <div className="col-span-2 flex items-center gap-3 sm:col-span-1">
                    <Link
                      href={`/reports/${report.reportId}`}
                      className="inline-flex items-center gap-1 text-xs font-medium text-brand hover:underline"
                    >
                      <Eye className="size-3.5" aria-hidden />
                      View
                    </Link>
                    <button
                      type="button"
                      onClick={() => download(report.reportId)}
                      disabled={isDownloading && downloadingId === report.reportId}
                      className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground disabled:opacity-50"
                    >
                      <Download className="size-3.5" aria-hidden />
                      {isDownloading && downloadingId === report.reportId ? "…" : "Download"}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </>
  );
}
