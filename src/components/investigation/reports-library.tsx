"use client";

import { useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { FileText, Search, Eye, Download } from "lucide-react";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { StatusBadge } from "@/components/common/status-badge";
import { InlineSpinner } from "@/components/common/loading-state";
import { CopyButton } from "@/components/common/copy-button";
import { useDownloadReport, useReportsList } from "@/hooks/use-investigation";
import { useSlashToFocus } from "@/hooks/use-slash-to-focus";
import { useRovingList } from "@/hooks/use-roving-list";
import { usePreferences } from "@/hooks/use-preferences";
import { RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { formatDateTime } from "@/lib/format";
import { ReportSummary, RiskCategory } from "@/types/investigation";

type RiskFilter = "all" | RiskCategory;
const RISK_FILTERS: { value: RiskFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: RiskCategory.Critical, label: "Critical" },
  { value: RiskCategory.HighRisk, label: "High" },
  { value: RiskCategory.Suspicious, label: "Suspicious" },
  { value: RiskCategory.Low, label: "Low" },
];

type SortOrder = "newest" | "oldest" | "risk" | "findings";
const SORT_OPTIONS: { value: SortOrder; label: string }[] = [
  { value: "newest", label: "Newest" },
  { value: "oldest", label: "Oldest" },
  { value: "risk", label: "Highest risk" },
  { value: "findings", label: "Most findings" },
];

function matchesQuery(item: ReportSummary, query: string): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    item.domain.toLowerCase().includes(q) ||
    item.targetUrl.toLowerCase().includes(q) ||
    item.reportId.toLowerCase().includes(q)
  );
}

function sortItems(items: ReportSummary[], order: SortOrder): ReportSummary[] {
  const sorted = [...items];
  switch (order) {
    case "oldest":
      return sorted.sort((a, b) => new Date(a.generatedAt).getTime() - new Date(b.generatedAt).getTime());
    case "risk":
      // A report without a risk score sorts to the bottom rather than being
      // dropped — never invent a score to compare with.
      return sorted.sort((a, b) => (b.riskScore ?? -1) - (a.riskScore ?? -1));
    case "findings":
      return sorted.sort((a, b) => b.findingsCount - a.findingsCount);
    case "newest":
    default:
      return sorted.sort((a, b) => new Date(b.generatedAt).getTime() - new Date(a.generatedAt).getTime());
  }
}

/**
 * The Reports library's data-bearing half — split out from `page.tsx` (a
 * server component, for the static `metadata` export) since listing real
 * generated reports needs a client-side query. Backed by the backend's
 * in-memory `ReportRepository` (or the mock service's own in-memory store)
 * — reports are session-lived, not permanently persisted; see
 * `backend/README.md`.
 *
 * Search/filter/sort are real, client-side operations over the already-
 * fetched report list — the same discipline `InvestigationWorkspace`'s
 * history table already follows. A previous version of this component
 * rendered these as permanently-disabled stub inputs; a control that's
 * shown but can never do anything is worse than no control, so this
 * either works for real or doesn't exist.
 */
export function ReportsLibrary() {
  const router = useRouter();
  const { data: reports, isPending, isError } = useReportsList();
  const { mutate: download, isPending: isDownloading, variables: downloadingId } = useDownloadReport();
  const { preferences } = usePreferences();
  const [query, setQuery] = useState("");
  const [riskFilter, setRiskFilter] = useState<RiskFilter>("all");
  const [sortOrder, setSortOrder] = useState<SortOrder>(preferences.reports.librarySort);
  const searchRef = useRef<HTMLInputElement>(null);
  useSlashToFocus(searchRef);

  const filtered = useMemo(() => {
    const items = reports ?? [];
    const byQuery = items.filter((item) => matchesQuery(item, query));
    const byRisk = riskFilter === "all" ? byQuery : byQuery.filter((item) => item.verdict === riskFilter);
    return sortItems(byRisk, sortOrder);
  }, [reports, query, riskFilter, sortOrder]);

  // J/K/Home/End move through the (already filtered/sorted) rows; Enter
  // opens the report's preview, same as clicking "View" — "D" downloads it,
  // same as clicking "Download".
  const roving = useRovingList({
    itemCount: filtered.length,
    onActivate: (index) => {
      const report = filtered[index];
      if (report) router.push(`/reports/${report.reportId}`);
    },
    onKey: (event) => {
      if (event.key.toLowerCase() === "d") {
        event.preventDefault();
        (event.currentTarget as HTMLElement).querySelector<HTMLButtonElement>('button[type="button"]')?.click();
        return true;
      }
      return false;
    },
  });

  return (
    <>
      <div className="mt-5 flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="relative flex-1 sm:max-w-xs">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground/60" aria-hidden />
          <input
            ref={searchRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search reports by domain or ID"
            aria-label="Search reports by domain or report ID"
            className="h-9 w-full rounded-sm border border-border bg-card pr-3 pl-8 text-sm text-foreground placeholder:text-muted-foreground/70 focus-visible:border-brand/40 focus-visible:outline-none"
          />
        </div>
        <select
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value as RiskFilter)}
          className="h-9 rounded-sm border border-border bg-card px-2.5 text-sm text-foreground"
          aria-label="Filter by verdict"
        >
          {RISK_FILTERS.map((f) => (
            <option key={f.value} value={f.value}>
              {f.label}
            </option>
          ))}
        </select>
        <select
          value={sortOrder}
          onChange={(e) => setSortOrder(e.target.value as SortOrder)}
          className="h-9 rounded-sm border border-border bg-card px-2.5 text-sm text-foreground"
          aria-label="Sort reports"
        >
          {SORT_OPTIONS.map((s) => (
            <option key={s.value} value={s.value}>
              {s.label}
            </option>
          ))}
        </select>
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
        ) : isError ? (
          <div className="px-4 py-6">
            <ErrorState
              title="Reports unavailable"
              description="The reports list couldn't be loaded. Please try again."
            />
          </div>
        ) : filtered.length === 0 ? (
          <div className="px-4 py-6">
            <EmptyState
              variant="inline"
              icon={<FileText className="size-4" aria-hidden />}
              title={reports && reports.length > 0 ? "No matching reports" : "No reports yet"}
              description={
                reports && reports.length > 0
                  ? "Try a different search term or filter."
                  : "Reports are generated from a completed investigation. Run one, then generate a report from its results page."
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-border">
            {filtered.map((report, index) => {
              const risk = RISK_CATEGORY_DISPLAY[report.verdict];
              return (
                <div
                  key={report.reportId}
                  ref={roving.registerItem(index)}
                  tabIndex={index === roving.activeIndex ? 0 : -1}
                  onKeyDown={(e) => roving.handleKeyDown(e, index)}
                  className="grid grid-cols-2 items-center gap-2 px-4 py-3 outline-none transition-colors focus-visible:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset sm:grid-cols-[1fr_auto_auto_auto_auto] sm:gap-4"
                >
                  <div className="min-w-0 sm:col-span-1">
                    <p className="text-technical truncate text-sm">{report.domain}</p>
                    <p className="flex items-center gap-1 text-technical text-xs text-muted-foreground">
                      {report.reportId}
                      <CopyButton value={report.reportId} label="report ID" />
                    </p>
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
