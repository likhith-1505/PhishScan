import { Container } from "@/components/layout/container";

const CAPABILITIES = [
  {
    index: "01",
    title: "Semantic intelligence",
    description: "Understand suspicious URL structure, lexical patterns, and brand impersonation signals.",
  },
  {
    index: "02",
    title: "Infrastructure intelligence",
    description:
      "Trace domains through IPs, ASNs, certificates, registrars, nameservers, and related infrastructure.",
  },
  {
    index: "03",
    title: "Evidence-driven assessment",
    description: "Turn raw observations into structured findings, risk, confidence, and recommendations.",
  },
] as const;

/** Editorial capability listing — deliberately not a row of identical feature cards. */
export function CapabilitySection() {
  return (
    <section className="border-b border-border">
      <Container className="py-16 sm:py-20">
        <p className="text-xs font-semibold tracking-[0.2em] text-muted-foreground uppercase">Capabilities</p>
        <div className="mt-6 divide-y divide-border border-t border-border">
          {CAPABILITIES.map((capability) => (
            <div
              key={capability.index}
              className="group relative grid grid-cols-[3rem_1fr] gap-x-6 gap-y-2 py-8 pl-5 -ml-5 transition-colors duration-200 sm:grid-cols-[6rem_minmax(0,28rem)_1fr] sm:gap-x-10 sm:py-10"
            >
              <span
                aria-hidden
                className="absolute top-0 left-0 h-full w-px origin-top scale-y-0 bg-brand transition-transform duration-300 ease-out group-hover:scale-y-100"
              />
              <span className="font-mono text-2xl font-light text-muted-foreground/50 transition-colors duration-200 group-hover:text-brand sm:text-3xl">
                {capability.index}
              </span>
              <h3 className="text-xl font-semibold tracking-tight text-foreground transition-transform duration-200 ease-out group-hover:translate-x-1 sm:text-2xl">
                {capability.title}
              </h3>
              <p className="col-span-2 mt-1 max-w-xl text-sm leading-relaxed text-muted-foreground sm:col-span-1 sm:mt-0 sm:self-center sm:text-base">
                {capability.description}
              </p>
            </div>
          ))}
        </div>
      </Container>
    </section>
  );
}
