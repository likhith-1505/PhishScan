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
  backgroundImage: "radial-gradient(circle at 1px 1px, rgba(255,255,255,0.07) 1px, transparent 0)",
  backgroundSize: "22px 22px",
};

/**
 * The homepage hero: the primary investigation entry point on the left,
 * a live product preview of the infrastructure graph on the right. Scoped
 * to a literal dark palette rather than the app's shared light tokens —
 * this is a one-off "product statement" section, not a themed surface.
 */
export function HeroSection() {
  const router = useRouter();

  function handleInvestigate(url: string) {
    router.push(`/investigate?url=${encodeURIComponent(url)}`);
  }

  return (
    <section className="relative overflow-hidden border-b border-border bg-zinc-950">
      <div className="pointer-events-none absolute inset-0" style={DOT_GRID_STYLE} aria-hidden />
      <Container className="relative grid grid-cols-1 items-center gap-12 py-16 sm:py-20 lg:grid-cols-[minmax(0,0.78fr)_minmax(0,1.22fr)] lg:gap-8 lg:py-24">
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, ease: "easeOut" }}
        >
          <p className="text-xs font-semibold tracking-[0.2em] text-brand uppercase">Threat intelligence</p>
          <h1 className="mt-4 text-[2.75rem] leading-[1.05] font-semibold tracking-tight text-zinc-50 sm:text-5xl lg:text-[3.25rem]">
            See what&rsquo;s behind a suspicious URL.
          </h1>
          <p className="mt-5 max-w-lg text-base leading-relaxed text-zinc-400">
            Investigate URL semantics, infrastructure relationships, certificates, and threat evidence before
            trusting a domain.
          </p>

          <div className="mt-9 max-w-xl">
            <UrlInputForm onSubmit={handleInvestigate} variant="hero" tone="dark" />
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <span className="text-xs text-zinc-500">Try:</span>
              {EXAMPLE_URLS.slice(0, 3).map((url) => (
                <Link
                  key={url}
                  href={`/investigate?url=${encodeURIComponent(url)}`}
                  className="rounded-full border border-white/10 px-2.5 py-1 font-mono text-xs text-zinc-400 transition-colors hover:border-white/25 hover:text-zinc-200"
                >
                  {new URL(url).hostname}
                </Link>
              ))}
            </div>
          </div>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.1, ease: "easeOut" }}
          className="relative"
        >
          <div className="rounded-xl border border-border bg-card p-4 shadow-2xl shadow-black/50 sm:p-5">
            <div className="mb-3 flex items-center justify-between">
              <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
                Infrastructure graph
              </p>
              <span className="rounded-full bg-muted px-2 py-0.5 text-[10px] font-medium text-muted-foreground">
                Preview
              </span>
            </div>
            <InfrastructureGraphCanvas graph={HERO_GRAPH} className="h-[22rem] sm:h-[30rem]" />
          </div>
        </motion.div>
      </Container>
    </section>
  );
}
