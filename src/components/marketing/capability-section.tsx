import { ArrowRight, Network } from "lucide-react";
import { Container } from "@/components/layout/container";

/**
 * Asymmetric capability composition — one dominant feature (infrastructure,
 * the product's actual differentiator) with two smaller supporting panels,
 * deliberately not three equal-weight cards.
 */
export function CapabilitySection() {
  return (
    <section className="border-b border-border">
      <Container className="py-14 sm:py-16">
        <p className="text-eyebrow">Capabilities</p>

        <div className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="rounded-md border border-border bg-card p-6 lg:col-span-7 lg:p-8">
            <div className="flex items-center gap-2 text-brand">
              <Network className="size-4" aria-hidden />
              <span className="text-xs font-semibold tracking-[0.14em] uppercase">Infrastructure</span>
            </div>
            <h3 className="mt-3 text-2xl font-semibold tracking-tight text-foreground sm:text-3xl">
              Trace a domain through the infrastructure behind it
            </h3>
            <p className="mt-3 max-w-md text-sm leading-relaxed text-muted-foreground">
              DNS resolution, hosting ASN, TLS certificates, registrar, and nameservers — assembled into a real
              relationship graph, not a single opaque score.
            </p>

            <div className="mt-6 flex flex-wrap items-center gap-x-1 gap-y-2 rounded-sm border border-border bg-muted/30 px-3 py-2.5">
              {["Domain", "IP", "ASN"].map((step, index, arr) => (
                <span key={step} className="flex items-center gap-1">
                  <span className="text-technical rounded-sm border border-border bg-card px-2 py-1 text-xs">
                    {step}
                  </span>
                  {index < arr.length - 1 ? (
                    <ArrowRight className="size-3 text-muted-foreground" aria-hidden />
                  ) : null}
                </span>
              ))}
              <span className="mx-2 h-4 w-px bg-border" aria-hidden />
              {["Registrar", "Certificate", "Related domains"].map((step, index, arr) => (
                <span key={step} className="flex items-center gap-1">
                  <span className="text-technical rounded-sm border border-border bg-card px-2 py-1 text-xs">
                    {step}
                  </span>
                  {index < arr.length - 1 ? (
                    <ArrowRight className="size-3 text-muted-foreground" aria-hidden />
                  ) : null}
                </span>
              ))}
            </div>
          </div>

          <div className="flex flex-col gap-4 lg:col-span-5">
            <div className="flex-1 rounded-md border border-border bg-card p-6">
              <span className="text-xs font-semibold tracking-[0.14em] text-muted-foreground uppercase">
                Semantic
              </span>
              <h3 className="mt-2 text-lg font-semibold tracking-tight text-foreground">
                URL structure &amp; lexical patterns
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
                Subdomain depth, brand-impersonation lexical patterns, and other structural signals in the URL
                itself.
              </p>
            </div>
            <div className="flex-1 rounded-md border border-border bg-card p-6">
              <span className="text-xs font-semibold tracking-[0.14em] text-muted-foreground uppercase">
                Evidence
              </span>
              <h3 className="mt-2 text-lg font-semibold tracking-tight text-foreground">
                Findings you can inspect, not just trust
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
                Every finding traces back to observed evidence — source, severity, and why it matters — so the
                assessment is auditable.
              </p>
            </div>
          </div>
        </div>
      </Container>
    </section>
  );
}
