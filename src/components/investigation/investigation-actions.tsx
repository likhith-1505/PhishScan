"use client";

import Link from "next/link";
import { FileText, SearchCheck } from "lucide-react";
import { Button } from "@/components/ui/button";

interface InvestigationActionsProps {
  /** Element id of the report section to scroll to. */
  reportSectionId: string;
}

/** The two actions available at the result level: start over, or jump to the report. */
export function InvestigationActions({ reportSectionId }: InvestigationActionsProps) {
  function scrollToReport() {
    document.getElementById(reportSectionId)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <div className="flex flex-col gap-3 sm:flex-row">
      <Button variant="default" className="gap-1.5" onClick={scrollToReport}>
        <FileText className="size-4" aria-hidden />
        Generate report
      </Button>
      <Button asChild variant="ghost" className="gap-1.5">
        <Link href="/investigate">
          <SearchCheck className="size-4" aria-hidden />
          Investigate another URL
        </Link>
      </Button>
    </div>
  );
}
