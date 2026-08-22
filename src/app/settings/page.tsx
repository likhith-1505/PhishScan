import { Suspense } from "react";
import type { Metadata } from "next";
import { Container } from "@/components/layout/container";
import { PageHeader } from "@/components/layout/page-header";
import { LoadingState } from "@/components/common/loading-state";
import { SettingsPageClient } from "@/components/settings/settings-page-client";

export const metadata: Metadata = {
  title: "Settings — PhishScan",
  description: "Configure how PhishScan behaves on this device.",
};

export default function SettingsPage() {
  return (
    <Container className="py-10">
      <PageHeader
        eyebrow="Configuration"
        title="Settings"
        description="Preferences are stored in this browser only — nothing here is sent to a server or shared between devices."
      />

      <div className="mt-8">
        <Suspense fallback={<LoadingState label="Loading settings…" />}>
          <SettingsPageClient />
        </Suspense>
      </div>
    </Container>
  );
}
