"use client";

import { useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { FileText, Search, Eye, Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { AccentEdge, Surface } from "@/components/ui/surface";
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
import { cn } from "@/lib/utils";
import { formatDateTime } from "@/lib/format";
import { ReportSummary, RiskCategory } from "@/types/investigation";

/** Verdict -> the Surface accent used for that report card's bloom and edge. */
const RISK_ACCENT: Record<RiskCategory, "critical" | "high" | "medium" | "low"> = {
  // "low" is the accent's neutral end, not a risk claim — the card's label
  // still reads "Not assessed".
  [RiskCategory.Unassessed]: "low",
  [RiskCategory.Critical]: "critical",
  [RiskCategory.HighRisk]: "high",
  [RiskCategory.Suspicious]: "medium",
  [RiskCategory.Guarded]: "low",
  [RiskCategory.Low]: "low",
};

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
      <div className="mt-6 flex flex-col gap-2 rounded-xl border border-border bg-surface-1/50 p-2 sm:flex-row sm:items-center">
        <div className="relative min-w-0 flex-1 sm:max-w-md">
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
        <div className="flex items-center gap-2 sm:ml-auto">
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

      {isPending ? (
        <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {[0, 1, 2].map((i) => (
            <div key={i} className="shimmer h-[9.5rem] rounded-xl border border-border bg-surface-1" />
          ))}
        </div>
      ) : isError ? (
        <div className="mt-4 rounded-xl border border-border bg-surface-1 px-5 py-6">
          <ErrorState
            title="Reports unavailable"
            description="The reports list couldn't be loaded. Please try again."
          />
        </div>
      ) : filtered.length === 0 ? (
        <div className="mt-4 rounded-xl border border-border bg-surface-1 px-5 py-8">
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
        <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {filtered.map((report, index) => {
            const risk = RISK_CATEGORY_DISPLAY[report.verdict];
            const accent = RISK_ACCENT[report.verdict];
            const isDownloading_ = isDownloading && downloadingId === report.reportId;
            return (
              <Surface
                key={report.reportId}
                level={1}
                accent={accent}
                interactive
                ref={roving.registerItem(index)}
                tabIndex={index === roving.activeIndex ? 0 : -1}
                onKeyDown={(e) => roving.handleKeyDown(e, index)}
                className="group/report flex flex-col p-4 outline-none focus-visible:ring-2 focus-visible:ring-ring/60"
              >
                <AccentEdge accent={accent} />

                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-foreground" title={report.domain}>
                      {report.domain}
                    </p>
                    <p className="text-technical mt-1 flex items-center gap-1 text-[10.5px] text-muted-foreground">
                      <span className="truncate">{report.reportId}</span>
                      <CopyButton value={report.reportId} label="report ID" />
                    </p>
                  </div>
                  <StatusBadge display={risk} size="sm" className="shrink-0" />
                </div>

                <div className="mt-4 flex items-end justify-between gap-4">
                  <div className="flex items-end gap-5">
                    <div>
                      <span className="text-metadata block">Risk</span>
                      <span
                        className={cn("text-numeric mt-0.5 block text-2xl font-semibold", risk.textClassName)}
                      >
                        {report.riskScore === undefined ? "—" : Math.round(report.riskScore)}
                      </span>
                    </div>
                    <div>
                      <span className="text-metadata block">Findings</span>
                      <span className="text-numeric mt-0.5 block text-2xl font-semibold text-foreground">
                        {report.findingsCount}
                      </span>
                    </div>
                  </div>
                  <span className="text-technical shrink-0 text-right text-[10.5px] leading-tight text-muted-foreground">
                    {formatDateTime(report.generatedAt)}
                  </span>
                </div>

                <div className="mt-4 flex items-center gap-1 border-t border-border pt-3">
                  <Button asChild variant="ghost" size="xs">
                    <Link href={`/reports/${report.reportId}`}>
                      <Eye className="size-3.5" aria-hidden />
                      Open report
                    </Link>
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={() => download(report.reportId)}
                    disabled={isDownloading_}
                    className="ml-auto"
                  >
                    {isDownloading_ ? <InlineSpinner /> : <Download className="size-3.5" aria-hidden />}
                    PDF
                  </Button>
                </div>
              </Surface>
            );
          })}
        </div>
      )}
    </>
  );
}
