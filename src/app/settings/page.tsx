import { Suspense } from "react";
import type { Metadata } from "next";
import { Container } from "@/components/layout/container";
import { LoadingState } from "@/components/common/loading-state";
import { SettingsPageClient } from "@/components/settings/settings-page-client";

export const metadata: Metadata = {
  title: "Settings — PhishScan",
  description: "Configure how PhishScan behaves on this device.",
};

export default function SettingsPage() {
  return (
    <Container className="py-10">
      <div className="border-b border-border pb-6">
        <p className="text-eyebrow">Settings</p>
        <h1 className="text-page-title mt-2 text-foreground">Settings</h1>
        <p className="mt-2 max-w-lg text-sm leading-relaxed text-muted-foreground">
          Configure how PhishScan behaves on this device.
        </p>
      </div>

      <div className="mt-8">
        <Suspense fallback={<LoadingState label="Loading settings…" />}>
          <SettingsPageClient />
        </Suspense>
      </div>
    </Container>
  );
}
