# PhishScan

PhishScan is a threat-intelligence investigation console built for Lukstack. You paste in a URL and it walks through the URL's semantics, its DNS/IP/ASN footprint, its TLS certificate, and any domains that share infrastructure with it, then rolls all of that into a risk score, a verdict, and a set of findings you can actually inspect.

This repo has two parts: the Next.js frontend at the root, and a FastAPI backend in [`backend/`](backend/README.md). The frontend runs standalone against a built-in mock investigation engine, or against the real backend if you point it at one — same UI, same data model, same everything, just a different `InvestigationService` implementation underneath. The backend can run its own infrastructure lookups for real too (DNS, RDAP, certificate transparency, ASN — see `backend/README.md`), but the actual verdict is still produced by deterministic mock detectors, not a trained model. What's real either way is the architecture: the typed domain model, the service boundary, and the API contract are built the way they'd need to be for real detection models to slot in later without a rewrite.

## What's here

The product reads as an investigation workspace, not a marketing site: primary nav is
**Investigate / Reports / Intelligence**, with a persistent light/dark theme toggle
(`components/layout/theme-toggle.tsx`, via `next-themes`) and a "+ New Investigation" CTA always
in reach.

- **Landing page** — an investigation entry point: eyebrow/headline/input above the fold, a real
  React Flow infrastructure-graph preview (mock demonstration data, clearly a preview rather than
  a live result), and a worked example investigation, all rendered from the same mock data the
  rest of the app uses.
- **`/investigate`** — a real investigation workspace, not a single long page. Submitting a URL (or
  opening a past one from history) lands on a tabbed case view — Overview / Findings /
  Infrastructure / Evidence / Report — with the target, verdict, risk score, and
  New investigation / Re-investigate / Generate report actions pinned above the tabs. See
  "Investigation workspace & history" below for what each tab shows and how reopening/
  re-investigating actually work. Model-derived values (risk score, confidence, signal strengths)
  are explicitly labeled "Model assessment · Experimental" wherever they appear — infrastructure
  evidence itself is not.
- **`/reports`** — a real reports library backed by the backend's report repository: search/filter/
  sort chrome plus a live list of previously generated reports (target, verdict, findings, generated
  date), or an honest "No reports yet" state if none exist. Session-lived — see "Report generation"
  below.
- **`/reports/[reportId]`** — a report's preview page: the same structured `SecurityReport` the PDF
  is built from (executive summary, ranked findings, infrastructure graph, technical evidence,
  evidence sources, graph context, recommendation, disclaimers), with a "Download PDF" action.
- **`/intelligence`** — what infrastructure intelligence PhishScan gathers (domain, IP, ASN,
  certificates, relationships) and how it feeds the assessment, written as product documentation
  rather than a research methodology page.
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
src/services/investigation-service.ts           the abstract interface (investigate, getInvestigation,
                                                 generateReport, getReport, listReports, downloadReport)
src/services/mock-investigation-service.ts      client-side deterministic mock implementation
src/services/http-investigation-service.ts      talks to the real backend's /api/v1 endpoints
src/services/investigation-service.instance.ts  the one place the concrete implementation is wired
                                                 in — switches on NEXT_PUBLIC_API_BASE_URL
src/lib/report-builder.ts                       TypeScript port of the backend's ReportBuilder, so
                                                 the mock service can produce a real SecurityReport
                                                 without a backend — see "Report generation" below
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

## Investigation workspace & history

`/investigate` with no `url`/`id` query param shows the workspace's entry state: the target-URL
input, and this session's real investigation history (`InvestigationService.listInvestigations`) —
searchable by domain/URL/id, filterable by verdict, sortable by newest/oldest/highest risk/most
findings, all client-side over the compact `InvestigationListItem` shape (never the full graph or
findings payload — see `backend/README.md`'s "Investigation history and diagnostics").

Submitting a URL routes to `/investigate?url=<url>` and runs a real (or mock) investigation.
Clicking a history row routes to `/investigate?id=<id>` instead, which only ever *reads* a
previously completed investigation (`getInvestigation`) — reopening a past case never re-runs the
pipeline. The one deliberate exception is the workspace header's **Re-investigate** action: it
takes the currently open investigation's target URL and submits it as a genuinely new investigation
(`?url=`), which always gets a new id and is added to history alongside the original — the two are
independent records, not an overwrite, which is what would let a future milestone compare
infrastructure across two points in time for the same target.

Once an investigation is loaded, its content is organized into tabs — switching tabs is local
component state, never a refetch:

- **Overview** — target/verdict/score (in the persistent header above the tabs), a partial-evidence
  notice if applicable, observed-evidence strip, the top 1–2 findings with a link to the full list,
  a node/edge/related-domain count teaser linking to the full graph, "why it was flagged", and the
  compact model-evidence metrics. Deliberately not a re-render of the other tabs.
- **Findings** — the full ranked findings list.
- **Infrastructure** — the full interactive graph workspace (see the graph note below), including
  node click *and* edge click: selecting a relationship opens a compact "why are these connected"
  panel (source → relationship → target) built only from fields the edge actually carries — there is
  no per-relationship timestamp or source-provider field in the wire contract today, so the panel
  says that plainly instead of inventing one.
- **Evidence** — technical evidence, semantic signals, an **evidence timeline** (chronological
  infrastructure observations derived from fields the result already has — registration date,
  certificate issuance, this investigation's own submit/complete time; an event is only ever shown
  because a real timestamp backs it, never with a placeholder "unavailable" time), and a collapsible
  **diagnostics** panel (real, measured per-provider latency, graph-construction time, total
  investigation latency, and an honest "Not deployed" for model latency — see
  `backend/README.md`).
- **Report** — shows an existing report's status if one was already generated for this
  investigation (via the real `/reports` list, filtered by investigation id), or the generation
  control if not. Report-building logic itself lives only in `ReportPanel`/`ReportBuilder` — never
  duplicated here.

## Report generation

Clicking "Generate report" on a completed investigation calls `InvestigationService.generateReport`,
which returns a fully structured `SecurityReport` (metadata, executive summary, assessment, ranked
findings, infrastructure analysis + graph, technical evidence, evidence sources, recommendation,
disclaimers — see `src/types/investigation.ts`) and lands the user on `/reports/[reportId]`, its
preview page.

- **Against the real backend** (`HttpInvestigationService`), that report is built by the backend's
  `ReportBuilder` and persisted in its `ReportRepository` — see `backend/README.md`'s "Report
  generation" section. "Download PDF" streams a real PDF (rendered with reportlab, not a screenshot
  of the web UI) from `GET /reports/{id}/download`.
- **Against the mock service**, `lib/report-builder.ts` is a hand-kept TypeScript port of the same
  `ReportBuilder` logic, producing an equivalent `SecurityReport` from mock investigation data —
  validated through the same `securityReportSchema` a real backend response is validated against.
  There is no client-side PDF renderer, so "Download PDF" downloads a plain-text rendering instead
  (`lib/report-builder.ts`'s `buildReportText`); everything else about the preview page is identical.

Either way, no report content is generated by an LLM — both builders are deterministic string
templates over structured investigation data, and the `/reports` library only ever lists what was
actually generated in the current process (an in-memory store on both the backend and, in mock
mode, the frontend itself) — never fabricated report history.

## A couple of things worth knowing

- **The infrastructure graph** (`components/investigation/infrastructure-graph.tsx`) is a real, interactive React Flow canvas, not an illustration. Node types (domain/IP/ASN/registrar/nameserver/TLS certificate) and edge relations (`resolves_to`, `announced_by`, `registered_with`, `delegated_to`, `presents_cert`, `shares_san`, `structurally_identical_to`) are the backend's actual `NodeType`/`EdgeType` enum values verbatim — the frontend no longer translates them through a separate wire vocabulary (see "Backend/frontend contract" below). Click a node and a detail panel opens with its relationships, sourced directly from backend metadata; click an edge instead and a relationship-explanation panel opens (source → relationship → target); either selection highlights connected edges and dims everything else. The same canvas powers the homepage preview (mock demonstration data), the example-investigation section, and the full investigate page — just with different sizing and controls enabled.
- **Backend/frontend contract:** `src/types/investigation.ts`'s `InfrastructureNodeType`/`InfrastructureRelation` and the backend's `domain.infrastructure.enums.NodeType`/`EdgeType` are the same vocabulary by construction, not just by convention — a prior lossy translation layer (`NODE_TYPE_WIRE_VALUE`/`EDGE_TYPE_WIRE_VALUE`) used to relabel real directed relationships (e.g. an IP's `ANNOUNCED_BY` an ASN) as same-type sibling relationships (`"shares_asn"`) on the wire, which didn't describe what actually happened. It's been removed; the API now serializes `node.type.value`/`edge.type.value` directly, and `backend/tests/test_api_investigations.py` asserts every emitted node/edge type is literally a member of the domain enum, so the two sides can't drift again silently.
- **Model status:** the current GraphSAGE and Transformer branches are experimental and not yet fused into the live detection API. Wherever a result's risk score, model confidence, or signal strengths are shown, `components/investigation/model-status-badge.tsx` marks them "Model assessment · Experimental" if the result is mock-derived (`isMock: true`) — which is every result today, even when the backend is doing real DNS/RDAP/certificate-transparency/ASN lookups underneath. Infrastructure evidence and the graph it produces can be real independent of that flag.
- **Dev-mode quirk:** under `next dev` (Turbopack), hard-loading `/investigate?url=...` directly — as opposed to typing a URL and clicking Investigate — can occasionally get stuck on the loading state. It's isolated to that one navigation path in Turbopack's dev server; the normal in-app flow and `next build && next start` are both unaffected. Worth re-checking against newer Next.js releases.
