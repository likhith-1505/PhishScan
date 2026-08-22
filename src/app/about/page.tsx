import type { Metadata } from "next";
import Link from "next/link";
import { Building2, Compass, Target } from "lucide-react";
import { Container } from "@/components/layout/container";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { Divider } from "@/components/common/divider";
import { APP_CREATOR } from "@/lib/app-info";
import { Button } from "@/components/ui/button";
import { Logo } from "@/components/brand/logo";

export const metadata: Metadata = {
  title: "About — PhishScan",
  description: "PhishScan is built by Lukstack to help people investigate suspicious URLs.",
};

export default function AboutPage() {
  return (
    <Container className="py-12">
      <div className="max-w-2xl">
        <Logo showLockup />
        <h1 className="mt-4 text-2xl font-semibold tracking-tight text-foreground">About PhishScan</h1>
        <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
          PhishScan is an investigation tool for understanding what is actually behind a URL — its semantics, its
          infrastructure, and the evidence that ties it to known patterns of abuse. It is built for people who need
          to make a fast, informed judgment about a link before they act on it.
        </p>
      </div>

      <Divider className="my-8" />

      <div className="grid grid-cols-1 gap-6 sm:grid-cols-3">
        <Card className="p-6">
          <SectionHeader title="Built by Lukstack" icon={<Building2 className="size-4" aria-hidden />} compact />
          <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
            Lukstack builds focused security tooling. PhishScan is our investigation console for phishing and
            infrastructure intelligence.
          </p>
          <p className="text-metadata mt-4 border-t border-border pt-3">
            Created by <span className="text-technical text-[11px] text-foreground">{APP_CREATOR}</span>
          </p>
        </Card>
        <Card className="p-6">
          <SectionHeader title="Our approach" icon={<Compass className="size-4" aria-hidden />} compact />
          <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
            Evidence over assertion. Every verdict is backed by structured, inspectable reasons rather than an
            opaque score.
          </p>
        </Card>
        <Card className="p-6">
          <SectionHeader title="Who it's for" icon={<Target className="size-4" aria-hidden />} compact />
          <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
            Security teams, researchers, and anyone who needs to evaluate a suspicious link before trusting it.
          </p>
        </Card>
      </div>

      <Divider className="my-8" />

      <div className="flex flex-col items-start gap-4 rounded-md border border-border bg-surface-2/60 p-6 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-sm font-medium text-foreground">Ready to investigate a URL?</p>
          <p className="mt-1 text-sm text-muted-foreground">Paste a link and see its evidence in seconds.</p>
        </div>
        <Button asChild>
          <Link href="/investigate">Open investigate</Link>
        </Button>
      </div>
    </Container>
  );
}
