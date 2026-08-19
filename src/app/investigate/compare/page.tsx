import { Suspense } from "react";
import type { Metadata } from "next";
import { InvestigationCompareWorkflow } from "@/components/investigation/investigation-compare";
import { LoadingState } from "@/components/common/loading-state";
import { Container } from "@/components/layout/container";

export const metadata: Metadata = {
  title: "Compare investigations — PhishScan",
  description: "Compare the observed infrastructure of two investigations of the same target.",
};

export default function InvestigateComparePage() {
  return (
    <Suspense
      fallback={
        <Container className="py-10">
          <LoadingState label="Loading comparison…" />
        </Container>
      }
    >
      <InvestigationCompareWorkflow />
    </Suspense>
  );
}
