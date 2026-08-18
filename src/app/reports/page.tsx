import type { Metadata } from "next";
import Link from "next/link";
import { Plus } from "lucide-react";
import { Container } from "@/components/layout/container";
import { Button } from "@/components/ui/button";
import { ReportsLibrary } from "@/components/investigation/reports-library";

export const metadata: Metadata = {
  title: "Reports — PhishScan",
  description: "Security assessment reports generated from PhishScan investigations.",
};

/**
 * The reports table/toolbar itself lives in `ReportsLibrary` (a client
 * component — listing real generated reports needs a client-side query);
 * this file stays a server component so the page keeps its static `metadata`.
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

      <ReportsLibrary />
    </Container>
  );
}
