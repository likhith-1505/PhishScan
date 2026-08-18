import type { Metadata } from "next";
import Link from "next/link";
import { FileText, Plus, Search, SlidersHorizontal, ArrowDownUp } from "lucide-react";
import { Container } from "@/components/layout/container";
import { EmptyState } from "@/components/common/empty-state";
import { Button } from "@/components/ui/button";

export const metadata: Metadata = {
  title: "Reports — PhishScan",
  description: "Security assessment reports generated from PhishScan investigations.",
};

/**
 * Reports are generated on demand from a completed investigation (see
 * `ReportPanel`/`buildReportMarkdown`) — there is no backend report store
 * yet, so there is nothing to list here beyond an honest empty state. The
 * toolbar below is real chrome for a real library view, just inert while
 * there's nothing to search/filter/sort — do not back this with fabricated
 * report records; when persistence exists, this page starts querying it and
 * the toolbar comes alive instead of rendering the state below.
 */
export default function ReportsPage() {
  return (
    <Container className="py-10">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border pb-6">
        <div>
          <p className="text-eyebrow">Reports</p>
          <h1 className="text-page-title mt-2 text-foreground">Security assessment reports</h1>
          <p className="mt-2 max-w-lg text-sm leading-relaxed text-muted-foreground">
            A report summarizes one completed investigation — verdict, risk score, structured findings, and evidence
            signals — as a downloadable document.
          </p>
        </div>
        <Button asChild size="sm" className="gap-1.5">
          <Link href="/investigate">
            <Plus className="size-3.5" aria-hidden />
            New investigation
          </Link>
        </Button>
      </div>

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
        <div className="hidden grid-cols-[1fr_auto_auto_auto] gap-4 border-b border-border bg-muted/30 px-4 py-2 sm:grid">
          <span className="text-metadata">Target</span>
          <span className="text-metadata">Verdict</span>
          <span className="text-metadata">Generated</span>
          <span className="text-metadata">Report</span>
        </div>
        <div className="px-4 py-6">
          <EmptyState
            variant="inline"
            icon={<FileText className="size-4" aria-hidden />}
            title="No reports yet"
            description="Reports are generated from a completed investigation. Run one, then generate a report from its results page."
          />
        </div>
      </div>
    </Container>
  );
}
