"use client";

import { Select } from "@/components/ui/select";
import { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { ArrowRight, Fingerprint, Network, Search, ShieldCheck, Waypoints } from "lucide-react";
import { UrlInputForm } from "@/components/investigation/url-input-form";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { StatusBadge } from "@/components/common/status-badge";
import { InlineSpinner } from "@/components/common/loading-state";
import { CopyButton } from "@/components/common/copy-button";
import { useInvestigationsList } from "@/hooks/use-investigation";
import { useSlashToFocus } from "@/hooks/use-slash-to-focus";
import { usePreferences } from "@/hooks/use-preferences";
import { useRovingList } from "@/hooks/use-roving-list";
import { useRegisterCommands } from "@/hooks/use-command-registry";
import { isMockMode } from "@/services/investigation-service.instance";
import { DEMO_INVESTIGATION_ID } from "@/mocks/demo-investigation";
import { RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { InvestigationListItem, RiskCategory } from "@/types/investigation";

const ANALYSIS_CATEGORIES = [
  { icon: Fingerprint, label: "Semantic" },
  { icon: Network, label: "Infrastructure" },
  { icon: ShieldCheck, label: "Certificates" },
  { icon: Waypoints, label: "Relationships" },
] as const;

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

function matchesQuery(item: InvestigationListItem, query: string): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  return item.targetDomain.toLowerCase().includes(q) || item.targetUrl.toLowerCase().includes(q) || item.id.toLowerCase().includes(q);
}

function sortItems(items: InvestigationListItem[], order: SortOrder): InvestigationListItem[] {
  const sorted = [...items];
  switch (order) {
    case "oldest":
      return sorted.sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime());
    case "risk":
      // Investigations without a risk score (e.g. a failed run) sort to the
      // bottom rather than being dropped — never invent a score to compare with.
      return sorted.sort((a, b) => (b.riskScore ?? -1) - (a.riskScore ?? -1));
    case "findings":
      return sorted.sort((a, b) => b.findingCount - a.findingCount);
    case "newest":
    default:
      return sorted.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  }
}

interface InvestigationWorkspaceProps {
  onSubmit: (url: string) => void;
  isLoading?: boolean;
}

/**
 * The pre-submission state of /investigate. Deliberately not a generic
 * "empty state" placeholder — it's the workspace itself: the input, what
 * it analyzes, and this session's real investigation history (search +
 * filter + sort, all client-side over the compact list endpoint — see
 * `GET /api/v1/investigations`).
 */
export function InvestigationWorkspace({ onSubmit, isLoading }: InvestigationWorkspaceProps) {
  const { data: investigations, isPending, isError } = useInvestigationsList();
  const { preferences, updateGeneral } = usePreferences();
  const [query, setQuery] = useState("");
  const [riskFilter, setRiskFilter] = useState<RiskFilter>("all");
  const [sortOrder, setSortOrder] = useState<SortOrder>(preferences.investigation.historySort);
  const searchRef = useRef<HTMLInputElement>(null);
  const historyRef = useRef<HTMLDivElement>(null);
  const riskFilterRef = useRef<HTMLSelectElement>(null);
  useSlashToFocus(searchRef);

  const focusFilterCommand = useMemo(
    () => [
      {
        id: "focus-history-filter",
        label: "Focus verdict filter",
        group: "Investigation",
        shortcut: "F",
        keywords: ["filter", "verdict", "risk"],
        run: () => riskFilterRef.current?.focus(),
      },
    ],
    [],
  );
  useRegisterCommands("investigation-workspace", focusFilterCommand);

  // Settings → General's "Default landing behavior": the page itself is
  // unchanged (it always shows both the input and the history together —
  // see the module doc comment), only whether it draws attention to the
  // history section on load. Runs once per mount, not on every preference
  // change, since re-scrolling out from under the user mid-session would
  // be surprising.
  useEffect(() => {
    if (preferences.general.landingBehavior === "history") {
      historyRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const filtered = useMemo(() => {
    const items = investigations ?? [];
    const byQuery = items.filter((item) => matchesQuery(item, query));
    const byRisk = riskFilter === "all" ? byQuery : byQuery.filter((item) => item.verdict === riskFilter);
    return sortItems(byRisk, sortOrder);
  }, [investigations, query, riskFilter, sortOrder]);

  const roving = useRovingList({ itemCount: filtered.length });

  return (
    <div>
      <p className="text-eyebrow">Investigations</p>
      <h1 className="text-page-title mt-2 text-foreground">New investigation</h1>
      <p className="mt-1 max-w-lg text-sm text-muted-foreground">
        Submit a URL to analyze its semantics, infrastructure, and supporting evidence.
      </p>

      <div className="mt-7 max-w-2xl">
        <p className="text-metadata">Target URL</p>
        <UrlInputForm
          onSubmit={onSubmit}
          isLoading={isLoading}
          variant="compact"
          className="mt-2"
          autoFocus={preferences.general.autoFocusUrlInput}
          defaultValue={preferences.general.rememberLastUrlInput ? preferences.general.lastUrlInput : ""}
          onBlurValue={(value) => {
            if (preferences.general.rememberLastUrlInput) updateGeneral({ lastUrlInput: value });
          }}
        />
        {isMockMode ? (
          <p className="mt-2 text-xs text-muted-foreground">
            No URL handy?{" "}
            <Link href={`/investigate?id=${DEMO_INVESTIGATION_ID}`} className="font-medium text-brand hover:underline">
              View a demo investigation
            </Link>
            .
          </p>
        ) : null}
      </div>

      <div className="mt-8 grid grid-cols-2 gap-px overflow-hidden rounded-md border border-border bg-border sm:grid-cols-4">
        {ANALYSIS_CATEGORIES.map(({ icon: Icon, label }) => (
          <div key={label} className="flex items-center gap-2 bg-card px-3 py-2.5">
            <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
            <span className="text-sm text-foreground">{label}</span>
          </div>
        ))}
      </div>

      <div id="history" ref={historyRef} className="mt-10 scroll-mt-20 border-t border-border pt-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-metadata">Investigations</p>
          {investigations && investigations.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground/60" aria-hidden />
                <input
                  ref={searchRef}
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search investigations"
                  aria-label="Search investigations by domain, URL, or investigation ID"
                  className="h-8 w-48 rounded-md border border-input bg-transparent pr-2 pl-8 text-xs text-foreground shadow-xs transition-[color,box-shadow] outline-none placeholder:text-muted-foreground/70 focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30"
                />
              </div>
              <Select
                ref={riskFilterRef}
                value={riskFilter}
                onChange={(e) => setRiskFilter(e.target.value as RiskFilter)}
                className="h-8 text-xs"
                aria-label="Filter by verdict"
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
                className="h-8 text-xs"
                aria-label="Sort investigations"
              >
                {SORT_OPTIONS.map((s) => (
                  <option key={s.value} value={s.value}>
                    {s.label}
                  </option>
                ))}
              </Select>
            </div>
          ) : null}
        </div>

        <div className="mt-3 overflow-hidden rounded-md border border-border">
          <div className="hidden grid-cols-[1fr_auto_auto_auto_auto] items-center gap-4 border-b border-border bg-surface-2/60 px-4 py-2 sm:grid">
            <span className="text-metadata">Target</span>
            <span className="text-metadata">Verdict</span>
            <span className="text-metadata">Findings</span>
            <span className="text-metadata">Created</span>
            <span className="text-metadata">Action</span>
          </div>

          {isPending ? (
            <div className="flex items-center gap-2 px-4 py-6 text-sm text-muted-foreground">
              <InlineSpinner /> Loading investigations…
            </div>
          ) : isError ? (
            <div className="px-4 py-6">
              <ErrorState
                title="Investigations unavailable"
                description="The investigation history couldn't be loaded. Please try again."
              />
            </div>
          ) : filtered.length === 0 ? (
            <div className="px-4 py-6">
              <EmptyState
                variant="inline"
                title={investigations && investigations.length > 0 ? "No matching investigations" : "No investigations"}
                description={
                  investigations && investigations.length > 0
                    ? "Try a different search term or filter."
                    : "Start by entering a URL to investigate above."
                }
              />
            </div>
          ) : (
            <div className="divide-y divide-border">
              {filtered.map((item, index) => {
                const risk = item.verdict ? RISK_CATEGORY_DISPLAY[item.verdict] : undefined;
                return (
                  <Link
                    key={item.id}
                    ref={roving.registerItem(index)}
                    tabIndex={index === roving.activeIndex ? 0 : -1}
                    onKeyDown={(e) => roving.handleKeyDown(e, index)}
                    href={`/investigate?id=${encodeURIComponent(item.id)}`}
                    className="grid grid-cols-2 items-center gap-2 px-4 py-3 outline-none transition-colors hover:bg-surface-2/70 focus-visible:bg-surface-2/70 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset sm:grid-cols-[1fr_auto_auto_auto_auto] sm:gap-4"
                  >
                    <div className="min-w-0 sm:col-span-1">
                      <p className="text-technical truncate text-sm">{item.targetDomain}</p>
                      <p className="flex items-center gap-1 text-technical text-xs text-muted-foreground">
                        {item.id}
                        <CopyButton value={item.id} label="investigation ID" />
                      </p>
                    </div>
                    {risk ? (
                      <StatusBadge display={risk} size="sm" />
                    ) : (
                      <span className="text-xs text-muted-foreground italic">
                        {item.status === "failed" ? "Failed" : "Pending"}
                      </span>
                    )}
                    <span className="text-sm text-foreground">{item.findingCount}</span>
                    <span className="text-xs text-muted-foreground">{formatDateTime(item.createdAt)}</span>
                    <span
                      className={cn(
                        "col-span-2 inline-flex items-center gap-1 text-xs font-medium text-brand sm:col-span-1",
                      )}
                    >
                      View
                      <ArrowRight className="size-3 shrink-0" aria-hidden />
                    </span>
                  </Link>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
