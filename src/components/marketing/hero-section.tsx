"use client";

import Link from "next/link";
import { motion } from "framer-motion";
import { useRouter } from "next/navigation";
import { Container } from "@/components/layout/container";
import { UrlInputForm } from "@/components/investigation/url-input-form";
import { InfrastructureGraphCanvas } from "@/components/investigation/infrastructure-graph";
import { HERO_GRAPH } from "@/mocks/hero-graph";
import { EXAMPLE_URLS } from "@/mocks/investigations";

/**
 * The product entry point: submit a URL on the left, the real graph canvas
 * on the right.
 *
 * The right-hand panel runs the *actual* `InfrastructureGraphCanvas` on
 * demonstration data — the same component the investigation workspace uses,
 * clearly labelled as demonstration data — so the landing page shows the
 * product rather than a picture of it.
 *
 * Deliberately built from the design tokens rather than a hardcoded
 * near-black plus a decorative dot grid: the hero now renders correctly in
 * both themes and reads as the same surface as the rest of the application.
 */
export function HeroSection() {
  const router = useRouter();

  function handleInvestigate(url: string) {
    router.push(`/investigate?url=${encodeURIComponent(url)}`);
  }

  return (
    <section className="border-b border-border">
      <Container className="grid grid-cols-1 gap-x-10 gap-y-10 py-12 sm:py-14 lg:grid-cols-[minmax(0,0.85fr)_minmax(0,1fr)] lg:items-center lg:py-16">
        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.35, ease: "easeOut" }}
          className="min-w-0"
        >
          <p className="text-eyebrow">URL investigation</p>
          <h1 className="text-display mt-4 max-w-[19ch] text-foreground text-balance">
            Investigate the infrastructure behind a URL.
          </h1>
          <p className="mt-5 max-w-lg text-[15px] leading-relaxed text-muted-foreground">
            PhishScan resolves a domain into the DNS records, hosting network, TLS certificates and registrar
            behind it, then shows the evidence for every finding — with the source it came from.
          </p>

          <div className="mt-8">
            <UrlInputForm onSubmit={handleInvestigate} variant="hero" />
            <div className="mt-3 flex flex-wrap items-center gap-x-2 gap-y-1.5">
              <span className="text-metadata">Try</span>
              {EXAMPLE_URLS.slice(0, 3).map((url) => (
                <Link
                  key={url}
                  href={`/investigate?url=${encodeURIComponent(url)}`}
                  className="text-technical rounded-sm border border-border px-2 py-1 text-xs text-muted-foreground transition-colors outline-none hover:border-foreground/25 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
                >
                  {new URL(url).hostname}
                </Link>
              ))}
            </div>
          </div>

          {/* The four evidence sources the pipeline actually queries — named
              honestly, not as marketing claims. */}
          <dl className="mt-9 grid max-w-lg grid-cols-2 gap-x-6 gap-y-4 border-t border-border pt-6 sm:grid-cols-4">
            {[
              { term: "DNS", detail: "A, AAAA, NS, MX" },
              { term: "RDAP", detail: "Registration" },
              { term: "CT logs", detail: "Certificates" },
              { term: "ASN", detail: "Hosting network" },
            ].map(({ term, detail }) => (
              <div key={term}>
                <dt className="text-technical text-sm text-foreground">{term}</dt>
                <dd className="mt-0.5 text-[11px] leading-snug text-muted-foreground">{detail}</dd>
              </div>
            ))}
          </dl>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.35, delay: 0.08, ease: "easeOut" }}
          className="min-w-0"
        >
          <div className="overflow-hidden rounded-md border border-border bg-card">
            <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-2.5">
              <p className="text-metadata">Infrastructure graph</p>
              <span className="text-metadata rounded-sm border border-border px-1.5 py-0.5 normal-case">
                Demonstration data
              </span>
            </div>
            <InfrastructureGraphCanvas
              graph={HERO_GRAPH}
              className="h-[19rem] !rounded-none !border-0 sm:h-[23rem] lg:h-[25rem]"
            />
          </div>
          <p className="mt-2.5 text-[11px] leading-relaxed text-muted-foreground">
            A real investigation graph: the target domain, the addresses it resolves to, the network announcing
            them, and the domains sharing its certificate.
          </p>
        </motion.div>
      </Container>
    </section>
  );
}
