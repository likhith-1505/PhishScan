import { FileSearch, Network, ShieldCheck } from "lucide-react";
import { Container } from "@/components/layout/container";
import { cn } from "@/lib/utils";

/**
 * Three capability panels on one consistent template — icon, label, heading,
 * body — sized by importance rather than styled differently from each
 * other. Infrastructure takes the wide cell because the relationship graph
 * is the product's actual differentiator; the other two are the same
 * component at a narrower width, not a second visual language.
 *
 * Each describes something the pipeline genuinely does today. Nothing here
 * claims a capability the backend doesn't have.
 */
const CAPABILITIES = [
  {
    icon: Network,
    label: "Infrastructure",
    title: "Trace a domain through the infrastructure behind it",
    body: "DNS resolution, hosting ASN, TLS certificates, registrar and nameservers — assembled into a relationship graph you can walk, not a single opaque score.",
    chain: ["Domain", "IP", "ASN"],
    wide: true,
  },
  {
    icon: FileSearch,
    label: "Semantic",
    title: "URL structure and lexical patterns",
    body: "Subdomain depth, brand-impersonation lexical patterns, and other structural signals in the URL itself.",
    wide: false,
  },
  {
    icon: ShieldCheck,
    label: "Evidence",
    title: "Findings you can inspect, not just trust",
    body: "Every finding traces back to observed evidence — its source, when it was seen, and whether it was observed directly or derived.",
    wide: false,
  },
] as const;

export function CapabilitySection() {
  return (
    <section className="border-t border-border">
      <Container className="py-16 sm:py-20">
        <p className="text-eyebrow">Capabilities</p>

        <div className="mt-8 grid grid-cols-1 gap-4 lg:grid-cols-12">
          {CAPABILITIES.map(({ icon: Icon, label, title, body, wide, ...rest }) => {
            const chain = "chain" in rest ? rest.chain : undefined;
            return (
              <article
                key={label}
                className={cn(
                  "transition-surface surface-lit elevation-1 flex flex-col rounded-xl border border-border bg-surface-1 p-6 hover:-translate-y-0.5 hover:border-border-strong hover:elevation-2",
                  wide ? "lg:col-span-6 lg:p-7" : "lg:col-span-3",
                )}
              >
                <div className="flex items-center gap-2.5">
                  <span className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-2 text-brand">
                    <Icon className="size-3.5" aria-hidden />
                  </span>
                  <span className="text-eyebrow">{label}</span>
                </div>
                <h3
                  className={
                    wide
                      ? "mt-3 max-w-sm text-xl leading-snug font-semibold tracking-tight text-foreground"
                      : "mt-3 text-base leading-snug font-semibold tracking-tight text-foreground"
                  }
                >
                  {title}
                </h3>
                <p className="mt-2.5 text-sm leading-relaxed text-muted-foreground">{body}</p>

                {chain ? (
                  <div className="mt-auto flex flex-wrap items-center gap-1.5 pt-6">
                    {chain.map((step, index) => (
                      <span key={step} className="flex items-center gap-1.5">
                        <span className="text-technical rounded-md border border-border bg-surface-2 px-2 py-1 text-xs">
                          {step}
                        </span>
                        {index < chain.length - 1 ? (
                          <span className="text-muted-foreground/60" aria-hidden>
                            &rarr;
                          </span>
                        ) : null}
                      </span>
                    ))}
                    <span className="ml-1 text-[11px] text-muted-foreground">
                      + registrar, certificate, related domains
                    </span>
                  </div>
                ) : null}
              </article>
            );
          })}
        </div>
      </Container>
    </section>
  );
}
