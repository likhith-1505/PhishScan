import type { Metadata } from "next";
import Link from "next/link";
import { Plus } from "lucide-react";
import { Container } from "@/components/layout/container";
import { PageHeader } from "@/components/layout/page-header";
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
      <PageHeader
        eyebrow="Reports"
        title="Security assessment reports"
        description={
          <>
            A report captures one completed investigation — verdict, risk score, structured findings and evidence
            provenance — as a downloadable document. Reports are held for this session only.
          </>
        }
        actions={
          <Button asChild size="sm" className="gap-1.5">
            <Link href="/investigate">
              <Plus className="size-3.5" aria-hidden />
              New investigation
            </Link>
          </Button>
        }
      />

      <ReportsLibrary />
    </Container>
  );
}
