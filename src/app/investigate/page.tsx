import { Suspense } from "react";
import type { Metadata } from "next";
import { InvestigateWorkflow } from "@/components/investigation/investigate-workflow";
import { LoadingState } from "@/components/common/loading-state";
import { Container } from "@/components/layout/container";

export const metadata: Metadata = {
  title: "Investigate a URL — PhishScan",
  description: "Analyze URL semantics, infrastructure relationships, and threat evidence.",
};

export default function InvestigatePage() {
  return (
    <Suspense
      fallback={
        <Container className="py-10">
          <LoadingState label="Loading investigation workflow…" />
        </Container>
      }
    >
      <InvestigateWorkflow />
    </Suspense>
  );
}
