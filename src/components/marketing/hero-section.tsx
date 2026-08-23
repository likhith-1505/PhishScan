"use client";

import Link from "next/link";
import { motion } from "framer-motion";
import { useRouter } from "next/navigation";
import { UrlInputForm } from "@/components/investigation/url-input-form";
import { InfrastructureGraphCanvas } from "@/components/investigation/infrastructure-graph";
import { ILLUSTRATIVE_GRAPH } from "@/components/marketing/illustrative-graph";

const RESOLVE_CHAIN = ["Domain", "DNS", "IP", "ASN", "Certificate", "Registrar"] as const;

/** Prefill suggestions for the input — just strings a visitor can click. No
 * investigation data is attached to them; submitting one runs the same real
 * pipeline as anything else typed in. */
const PLACEHOLDER_URLS = ["https://github.com", "https://wikipedia.org", "https://example.com"] as const;

/**
 * The product's entry point, composed as an investigation workspace rather
 * than a marketing hero: a statement, the command console, and the real
 * graph canvas running live demonstration data beside it.
 *
 * The right-hand panel mounts the actual `InfrastructureGraphCanvas` the
 * investigation workspace uses — same component, same layout engine, same
 * interactions — labelled as demonstration data. Nothing here is a
 * screenshot or a mock-up of the product.
 */
export function HeroSection() {
  const router = useRouter();

  function handleInvestigate(url: string) {
    router.push(`/investigate?url=${encodeURIComponent(url)}`);
  }

  return (
    <section className="ambient-grid relative overflow-hidden">
      <div className="mx-auto w-full max-w-[88rem] px-4 pt-14 pb-16 sm:px-6 sm:pt-20 lg:px-8 lg:pt-24 lg:pb-24">
        <div className="grid grid-cols-1 items-center gap-x-12 gap-y-12 lg:grid-cols-[minmax(0,0.92fr)_minmax(0,1.08fr)]">
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
            className="min-w-0"
          >
            <span className="text-eyebrow inline-flex items-center gap-2">
              <span aria-hidden className="size-1 rounded-full bg-brand" />
              Infrastructure intelligence
            </span>

            <h1 className="text-display mt-5 text-foreground">
              See what&rsquo;s behind
              <br />
              <span className="text-muted-foreground">the URL.</span>
            </h1>

            <p className="mt-6 max-w-lg text-[15px] leading-relaxed text-muted-foreground">
              PhishScan resolves a domain into the DNS records, hosting network, TLS certificates and registrar
              behind it — then shows the evidence for every finding, with the source it came from.
            </p>

            <div className="mt-8 max-w-xl">
              <UrlInputForm onSubmit={handleInvestigate} variant="hero" />
              <div className="mt-3.5 flex flex-wrap items-center gap-x-2 gap-y-1.5">
                <span className="text-metadata">Try</span>
                {PLACEHOLDER_URLS.map((url: string) => (
                  <Link
                    key={url}
                    href={`/investigate?url=${encodeURIComponent(url)}`}
                    className="text-technical rounded-md border border-border bg-surface-1/60 px-2 py-1 text-[11px] text-muted-foreground transition-surface outline-none hover:border-border-strong hover:bg-surface-2 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/60"
                  >
                    {new URL(url).hostname}
                  </Link>
                ))}
              </div>
            </div>

            {/* The resolution chain the pipeline actually walks. */}
            <div className="mt-10 flex flex-wrap items-center gap-x-2 gap-y-2 border-t border-border pt-6">
              {RESOLVE_CHAIN.map((step, index) => (
                <span key={step} className="flex items-center gap-2">
                  <span className="text-metadata !tracking-[0.1em] text-foreground/70">{step}</span>
                  {index < RESOLVE_CHAIN.length - 1 ? (
                    <span aria-hidden className="text-muted-foreground/40">
                      &rarr;
                    </span>
                  ) : null}
                </span>
              ))}
            </div>
          </motion.div>

          <motion.div
            initial={{ opacity: 0, scale: 0.985 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.5, delay: 0.1, ease: [0.22, 1, 0.36, 1] }}
            className="min-w-0"
          >
            <div className="surface-lit elevation-3 overflow-hidden rounded-xl border border-border bg-surface-1/85">
              <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
                <div className="flex items-center gap-2">
                  <span aria-hidden className="pulse-dot size-1.5 rounded-full bg-data" />
                  <p className="text-metadata">Infrastructure graph</p>
                </div>
                <span className="text-metadata rounded-md border border-border px-1.5 py-0.5">
                  Demonstration data
                </span>
              </div>
              <InfrastructureGraphCanvas
                graph={ILLUSTRATIVE_GRAPH}
                className="h-[21rem] !rounded-none !border-0 !bg-transparent sm:h-[26rem] lg:h-[31rem]"
              />
            </div>
            <p className="mt-3 text-[11px] leading-relaxed text-muted-foreground">
              The target domain, the addresses it resolves to, the network announcing them, and the domains
              sharing its certificate — the same canvas an investigation opens into.
            </p>
          </motion.div>
        </div>
      </div>
    </section>
  );
}
