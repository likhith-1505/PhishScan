"use client";

import Link from "next/link";
import { motion } from "framer-motion";
import { useRouter } from "next/navigation";
import { Container } from "@/components/layout/container";
import { UrlInputForm } from "@/components/investigation/url-input-form";
import { InfrastructureGraphCanvas } from "@/components/investigation/infrastructure-graph";
import { HERO_GRAPH } from "@/mocks/hero-graph";
import { EXAMPLE_URLS } from "@/mocks/investigations";

const DOT_GRID_STYLE = {
  backgroundImage: "radial-gradient(circle at 1px 1px, rgba(255,255,255,0.06) 1px, transparent 0)",
  backgroundSize: "24px 24px",
};

/**
 * The homepage hero: the primary investigation entry point on the left, a
 * live product preview of the infrastructure graph on the right — the graph
 * gets the larger share of the composition and sits directly on the hero
 * surface rather than nested inside its own framed card, so it reads as the
 * product itself rather than a screenshot of it.
 */
export function HeroSection() {
  const router = useRouter();

  function handleInvestigate(url: string) {
    router.push(`/investigate?url=${encodeURIComponent(url)}`);
  }

  return (
    <section className="relative overflow-hidden border-b border-border bg-zinc-950">
      <div className="pointer-events-none absolute inset-0" style={DOT_GRID_STYLE} aria-hidden />
      <Container className="relative grid grid-cols-1 gap-10 py-14 sm:py-16 lg:grid-cols-[minmax(0,0.62fr)_minmax(0,0.98fr)] lg:items-stretch lg:gap-6 lg:py-0">
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, ease: "easeOut" }}
          className="flex flex-col justify-center lg:py-20"
        >
          <p className="text-xs font-semibold tracking-[0.2em] text-brand uppercase">Threat intelligence</p>
          <h1 className="mt-4 text-[2.5rem] leading-[1.05] font-semibold tracking-tight text-zinc-50 sm:text-[2.75rem] lg:text-5xl">
            See what&rsquo;s behind a suspicious URL.
          </h1>
          <p className="mt-4 max-w-md text-[15px] leading-relaxed text-zinc-400">
            Investigate URL semantics, infrastructure relationships, certificates, and threat evidence before
            trusting a domain.
          </p>

          <div className="mt-8 max-w-xl">
            <UrlInputForm onSubmit={handleInvestigate} variant="hero" tone="dark" />
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <span className="text-xs text-zinc-500">Try:</span>
              {EXAMPLE_URLS.slice(0, 3).map((url) => (
                <Link
                  key={url}
                  href={`/investigate?url=${encodeURIComponent(url)}`}
                  className="rounded-sm border border-white/10 px-2.5 py-1 font-mono text-xs text-zinc-400 transition-colors hover:border-white/25 hover:text-zinc-200"
                >
                  {new URL(url).hostname}
                </Link>
              ))}
            </div>
          </div>

          <dl className="mt-9 grid max-w-md grid-cols-3 gap-4 border-t border-white/10 pt-5">
            <div>
              <dt className="text-[11px] font-medium tracking-wide text-zinc-500 uppercase">No account</dt>
              <dd className="mt-0.5 text-xs text-zinc-400">required to start</dd>
            </div>
            <div>
              <dt className="text-[11px] font-medium tracking-wide text-zinc-500 uppercase">Infrastructure</dt>
              <dd className="mt-0.5 text-xs text-zinc-400">DNS, IP, ASN, TLS</dd>
            </div>
            <div>
              <dt className="text-[11px] font-medium tracking-wide text-zinc-500 uppercase">Evidence-based</dt>
              <dd className="mt-0.5 text-xs text-zinc-400">not a black-box score</dd>
            </div>
          </dl>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.1, ease: "easeOut" }}
          className="relative flex flex-col border-white/10 py-6 lg:border-l lg:py-10 lg:pl-6"
        >
          <div className="mb-3 flex items-center justify-between">
            <p className="text-xs font-medium tracking-wide text-zinc-500 uppercase">Infrastructure graph</p>
            <span className="rounded-sm border border-white/10 px-2 py-0.5 text-[10px] font-medium text-zinc-500">
              Demonstration data
            </span>
          </div>
          <InfrastructureGraphCanvas graph={HERO_GRAPH} className="min-h-[22rem] flex-1 !border-white/10 !bg-white/[0.02] sm:min-h-[30rem]" />
        </motion.div>
      </Container>
    </section>
  );
}
