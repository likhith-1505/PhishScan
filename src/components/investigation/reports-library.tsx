"use client";

import { useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { FileText, Search, Eye, Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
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
      {/* One bordered toolbar rather than three controls floating on the
          page — search, verdict filter and sort read as a single filtering
          surface, and the result count on the right tells the analyst what
          the filters actually did. */}
      <div className="mt-5 flex flex-col gap-2 rounded-md border border-border bg-card/40 p-2 sm:flex-row sm:items-center">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground/70" aria-hidden />
          <input
            ref={searchRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by domain, URL, or report ID"
            aria-label="Search reports by domain or report ID"
            className="h-9 w-full rounded-md border border-input bg-transparent pr-3 pl-8 text-sm text-foreground shadow-xs transition-[color,box-shadow] outline-none placeholder:text-muted-foreground/70 focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30"
          />
        </div>
        <div className="flex items-center gap-2">
          <Select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value as RiskFilter)}
            aria-label="Filter by verdict"
            className="sm:w-36"
          >
            {RISK_FILTERS.map((f) => (
              <option key={f.value} value={f.value}>
                {f.value === "all" ? "All verdicts" : f.label}
              </option>
            ))}
          </Select>
          <Select
            value={sortOrder}
            onChange={(e) => setSortOrder(e.target.value as SortOrder)}
            aria-label="Sort reports"
            className="sm:w-40"
          >
            {SORT_OPTIONS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </Select>
          {reports && reports.length > 0 ? (
            <span className="text-metadata ml-auto shrink-0 tabular-nums sm:ml-1">
              {filtered.length}/{reports.length}
            </span>
          ) : null}
        </div>
      </div>

      <div className="mt-4 overflow-hidden rounded-md border border-border">
        <div className="hidden grid-cols-[minmax(0,1fr)_7.5rem_5rem_11rem_9rem] items-center gap-4 border-b border-border bg-muted/40 px-4 py-2.5 sm:grid">
          <span className="text-metadata">Target</span>
          <span className="text-metadata">Verdict</span>
          <span className="text-metadata text-right">Findings</span>
          <span className="text-metadata">Generated</span>
          <span className="text-metadata text-right">Actions</span>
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
                  className="group grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-2 px-4 py-3 outline-none transition-colors hover:bg-muted/25 focus-visible:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset sm:grid-cols-[minmax(0,1fr)_7.5rem_5rem_11rem_9rem] sm:gap-y-0"
                >
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-foreground">{report.domain}</p>
                    <p className="text-technical mt-0.5 flex items-center gap-1 text-[11px] text-muted-foreground">
                      <span className="truncate">{report.reportId}</span>
                      <CopyButton value={report.reportId} label="report ID" />
                    </p>
                  </div>
                  <div className="justify-self-end sm:justify-self-start">
                    <StatusBadge display={risk} size="sm" />
                  </div>
                  <span className="text-technical hidden text-right text-sm tabular-nums text-foreground sm:block">
                    {report.findingsCount}
                  </span>
                  <span className="text-technical hidden text-xs text-muted-foreground sm:block">
                    {formatDateTime(report.generatedAt)}
                  </span>
                  <div className="col-span-2 flex items-center gap-1 sm:col-span-1 sm:justify-end">
                    <Button asChild variant="ghost" size="xs" className="text-muted-foreground hover:text-foreground">
                      <Link href={`/reports/${report.reportId}`}>
                        <Eye className="size-3.5" aria-hidden />
                        View
                      </Link>
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => download(report.reportId)}
                      disabled={isDownloading && downloadingId === report.reportId}
                      className="text-muted-foreground hover:text-foreground"
                    >
                      {isDownloading && downloadingId === report.reportId ? (
                        <InlineSpinner />
                      ) : (
                        <Download className="size-3.5" aria-hidden />
                      )}
                      PDF
                    </Button>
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
