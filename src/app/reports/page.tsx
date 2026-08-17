import type { Metadata } from "next";
import Link from "next/link";
import { FileText, Plus } from "lucide-react";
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
 * yet, so there is nothing to list here beyond an honest empty state. Do
 * not back this with fabricated report records; when persistence exists,
 * this page starts querying it instead of rendering the state below.
 */
export default function ReportsPage() {
  return (
    <Container className="py-12">
      <p className="text-xs font-semibold tracking-[0.2em] text-muted-foreground uppercase">Reports</p>
      <h1 className="mt-2 text-2xl font-semibold tracking-tight text-foreground">Security assessment reports</h1>
      <p className="mt-3 max-w-lg text-sm leading-relaxed text-muted-foreground">
        A report summarizes one completed investigation — verdict, risk score, structured findings, and evidence
        signals — as a downloadable document.
      </p>

      <div className="mt-8 max-w-lg">
        <EmptyState
          icon={<FileText className="size-4" aria-hidden />}
          title="No reports yet"
          description="Reports are generated from a completed investigation. Run one, then generate a report from its results page."
          action={
            <Button asChild size="sm" className="gap-1.5">
              <Link href="/investigate">
                <Plus className="size-3.5" aria-hidden />
                New investigation
              </Link>
            </Button>
          }
        />
      </div>
    </Container>
  );
}
