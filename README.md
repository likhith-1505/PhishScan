# PhishScan

PhishScan is a threat-intelligence investigation console built for Lukstack. You paste in a URL and it walks through the URL's semantics, its DNS/IP/ASN footprint, its TLS certificate, and any domains that share infrastructure with it, then rolls all of that into a risk score, a verdict, and a set of findings you can actually inspect.

This repo has two parts: the Next.js frontend at the root, and a FastAPI backend in [`backend/`](backend/README.md). The frontend runs standalone against a built-in mock investigation engine, or against the real backend if you point it at one — same UI, same data model, same everything, just a different `InvestigationService` implementation underneath. The backend can run its own infrastructure lookups for real too (DNS, RDAP, certificate transparency, ASN — see `backend/README.md`), but the actual verdict is still produced by deterministic mock detectors, not a trained model. What's real either way is the architecture: the typed domain model, the service boundary, and the API contract are built the way they'd need to be for real detection models to slot in later without a rewrite.

## What's here

- **Landing page** — dark hero with a live infrastructure-graph preview, three capability blurbs, and a worked example investigation, all rendered from the same mock data the rest of the app uses.
- **`/investigate`** — paste a URL, watch it move through an analysis checklist, then land on the results: risk score, confidence, evidence coverage, findings, an interactive graph you can click into, semantic/infrastructure signal comparisons, and a collapsible technical-details panel.
- **`/research`** — the methodology behind the scoring, written for a visitor rather than a changelog.
- **`/about`** — who's behind it.

Nothing on this build reflects a real trained model or real threat intelligence — the frontend's built-in mock is entirely fabricated, and even when the backend is doing real DNS/RDAP/certificate lookups, the verdict itself still comes from deterministic mock detectors. Every result is marked as such in the type system (`isMock: true`), and where the same domain is investigated twice against the mock engine, the data is deterministic — the same URL always produces the same result, which keeps demos and screenshots stable.

## Stack

**Frontend:** Next.js 16 (App Router, Turbopack) · TypeScript · Tailwind CSS v4 · shadcn/ui on Radix · React Flow · Framer Motion · TanStack Query · Zod
**Backend:** FastAPI · Pydantic v2 · pydantic-settings · uvicorn — see [`backend/README.md`](backend/README.md)

## Running it

The frontend works entirely on its own, no backend required:

```bash
npm install
npm run dev
```

Then open [http://localhost:3000](http://localhost:3000).

- `npm run build` — production build
- `npm run start` — serve that build
- `npm run lint` — ESLint

To run against the real backend instead of the built-in mock, start the backend (see
[`backend/README.md`](backend/README.md)) and point the frontend at it via
`NEXT_PUBLIC_API_BASE_URL` — copy `.env.example` to `.env.local`:

```bash
cp .env.example .env.local   # sets NEXT_PUBLIC_API_BASE_URL=http://localhost:8000
npm run dev
```

`NEXT_PUBLIC_API_BASE_URL` is read at **build time**, not at container/server start — it's inlined
into the client bundle, since the investigation request is made from the browser. Rebuild after
changing it; a runtime-only env change on an already-built app has no effect.

### Running both with containers

```bash
# Docker
docker compose up --build

# Podman — HEALTHCHECK metadata needs the docker image format; podman-compose applies the
# compose file's own healthcheck config regardless, but build with --format docker if you
# want the image-level HEALTHCHECK instruction preserved too
podman-compose up --build
```

This builds and runs both services together — backend on `:8000`, frontend on `:3000`, wired to
each other via `NEXT_PUBLIC_API_BASE_URL` in `docker-compose.yml`. Each service also has a
standalone `Dockerfile` (`backend/Dockerfile`, `Dockerfile` at the root) if you want to build or
run just one:

```bash
podman build --format docker -t phishscan-backend ./backend
podman run -d -p 8000:8000 phishscan-backend

podman build --format docker -t phishscan-frontend \
  --build-arg NEXT_PUBLIC_API_BASE_URL=http://localhost:8000 .
podman run -d -p 3000:3000 phishscan-frontend
```

Swap `podman`/`podman-compose` for `docker`/`docker compose` — both Dockerfiles are plain OCI
images with no Docker-specific instructions, and were built and run against Podman during
development. Both images run as a non-root user and carry a container health check.

## How it's put together

The UI never imports mock data directly. Everything goes through a typed service interface, so which implementation is behind it — mock or real backend — is decided in one file:

```
src/types/investigation.ts                     the domain model — RiskCategory, Classification,
                                                 Finding, Evidence, the full InvestigationResult shape
src/types/schemas.ts                            a Zod mirror of that model; every result, mock or
                                                 from the real backend, is validated against it
                                                 before it reaches a component
src/services/investigation-service.ts           the abstract interface (investigate, getInvestigation, generateReport)
src/services/mock-investigation-service.ts      client-side deterministic mock implementation
src/services/http-investigation-service.ts      talks to the real backend's /api/v1 endpoints
src/services/investigation-service.instance.ts  the one place the concrete implementation is wired
                                                 in — switches on NEXT_PUBLIC_API_BASE_URL
src/lib/report.ts                               shared report-markdown builder used by both services
src/hooks/use-investigation.ts                  TanStack Query hooks — what components actually call
src/mocks/investigations.ts                     the mock generator itself
```

To connect a different backend, write an `InvestigationService` implementation against your API and swap it in at `investigation-service.instance.ts`. Nothing above the service layer needs to change.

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
