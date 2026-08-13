# PhishScan

PhishScan is a threat-intelligence investigation console built for Lukstack. You paste in a URL and it walks through the URL's semantics, its DNS/IP/ASN footprint, its TLS certificate, and any domains that share infrastructure with it, then rolls all of that into a risk score, a verdict, and a set of findings you can actually inspect.

This repo is the frontend only. There's no real backend behind it yet — investigations are produced by a deterministic mock engine (more on that below), which is intentional. The UI, the data model, and the service boundary are all built the way they'd need to be for a real scoring backend to slot in later without a rewrite.

## What's here

- **Landing page** — dark hero with a live infrastructure-graph preview, three capability blurbs, and a worked example investigation, all rendered from the same mock data the rest of the app uses.
- **`/investigate`** — paste a URL, watch it move through an analysis checklist, then land on the results: risk score, confidence, evidence coverage, findings, an interactive graph you can click into, semantic/infrastructure signal comparisons, and a collapsible technical-details panel.
- **`/research`** — the methodology behind the scoring, written for a visitor rather than a changelog.
- **`/about`** — who's behind it.

Nothing on this build reflects a real model or real threat intelligence. Every result comes from `generateMockInvestigation()`, deterministically seeded from the domain — the same URL always produces the same result, which keeps demos and screenshots stable — but it's fabricated data, clearly marked as such in the type system (`isMock: true` on every result).

## Stack

Next.js 16 (App Router, Turbopack) · TypeScript · Tailwind CSS v4 · shadcn/ui on Radix · React Flow · Framer Motion · TanStack Query · Zod

## Running it

```bash
npm install
npm run dev
```

Then open [http://localhost:3000](http://localhost:3000).

- `npm run build` — production build
- `npm run start` — serve that build
- `npm run lint` — ESLint

## How it's put together

The UI never imports mock data directly. Everything goes through a typed service interface, so swapping in a real backend later is a one-file change:

```
src/types/investigation.ts                     the domain model — RiskCategory, Classification,
                                                 Finding, Evidence, the full InvestigationResult shape
src/types/schemas.ts                            a Zod mirror of that model; every mock result is
                                                 validated against it before it reaches a component
src/services/investigation-service.ts           the abstract interface (investigate, getInvestigation, generateReport)
src/services/mock-investigation-service.ts      today's implementation — deterministic mock data
src/services/investigation-service.instance.ts  the one place the concrete implementation is wired in
src/hooks/use-investigation.ts                  TanStack Query hooks — what components actually call
src/mocks/investigations.ts                     the mock generator itself
```

To connect a real backend, write an `InvestigationService` implementation against your API and swap it in at `investigation-service.instance.ts`. Nothing above the service layer needs to change.

Components are organized by what they're for rather than dumped in one folder:

```
src/components/ui/             shadcn primitives (button, card, input, ...)
src/components/common/         small shared building blocks (status badges, empty/error/loading states)
src/components/brand/          the logo
src/components/layout/         header, footer, page container
src/components/marketing/      homepage sections (hero, capabilities, example investigation)
src/components/investigation/  everything on the /investigate screen — graph, findings,
                                risk score, technical panel, and so on
```

## A couple of things worth knowing

- **The infrastructure graph** (`components/investigation/infrastructure-graph.tsx`) is a real, interactive React Flow canvas, not an illustration. Click a node and a detail panel opens with its relationships. The same canvas powers the homepage preview, the example-investigation section, and the full investigate page — just with different sizing and controls enabled.
- **Dev-mode quirk:** under `next dev` (Turbopack), hard-loading `/investigate?url=...` directly — as opposed to typing a URL and clicking Investigate — can occasionally get stuck on the loading state. It's isolated to that one navigation path in Turbopack's dev server; the normal in-app flow and `next build && next start` are both unaffected. Worth re-checking against newer Next.js releases.
