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
- **`/reports`** — a real reports library backed by the backend's report repository: real,
  client-side search (domain/URL/report id), verdict filter, and sort (newest/oldest/highest risk/
  most findings) — the same discipline `InvestigationWorkspace`'s history table already follows —
  over a live list of previously generated reports (target, verdict, findings, generated date), or
  an honest "No reports yet" state if none exist, or "Reports unavailable" if the list itself
  couldn't be loaded (never silently shown as "no reports" instead). Session-lived — see "Report
  generation" below.
- **`/reports/[reportId]`** — a report's preview page: the same structured `SecurityReport` the PDF
  is built from (executive summary, ranked findings, infrastructure graph, technical evidence,
  evidence sources, graph context, recommendation, disclaimers), with a "Download PDF" action.
- **`/intelligence`** — what infrastructure intelligence PhishScan gathers (domain, IP, ASN,
  certificates, relationships) and how it feeds the assessment, written as product documentation
  rather than a research methodology page.
- **`/about`** — who's behind it.
- **`/settings`** — how PhishScan behaves on this device: theme, default landing/tab/sort
  behavior, graph defaults, report behavior, and a technical About panel (version, backend status).
  See "Settings & preferences" below.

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

The frontend needs a data source, and there are exactly two — chosen
explicitly, never by default:

```bash
cp .env.example .env.local   # sets NEXT_PUBLIC_API_BASE_URL=http://localhost:8000
npm run dev
```

| Configuration | Engine | Data |
| --- | --- | --- |
| `NEXT_PUBLIC_API_BASE_URL` set | that backend | whatever the backend observed; failures surface as errors |
| `NEXT_PUBLIC_DEMO_MODE=true` | client-side generator | simulated, and labelled as such throughout |
| neither | none | the app reports that no backend is configured and produces nothing |

The third row used to be the second: an unset API URL silently selected the
generator, so a misconfigured deployment produced fabricated investigations
indistinguishable from real ones. Demo data is now something you ask for,
never something you fall into. The shell's engine readout shows which of the
three is active.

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
findings payload — see `backend/README.md`'s "Investigation history and diagnostics"). In mock mode
(no `NEXT_PUBLIC_API_BASE_URL` configured), this entry state also links to one deterministic,
hand-built **demo investigation** (`src/mocks/demo-investigation.ts`) — a realistic multi-node
phishing infrastructure case (IPs, ASN, registrar, nameservers, a certificate with SAN
relationships, sibling domains, several findings) for exploring the workspace without submitting a
real URL. It never enters real investigation history and is always marked with a visible "Demo
data" badge in the header — never silently indistinguishable from a real result.

Submitting a URL routes to `/investigate?url=<url>` and runs a real (or mock) investigation.
Clicking a history row routes to `/investigate?id=<id>` instead, which only ever *reads* a
previously completed investigation (`getInvestigation`) — reopening a past case never re-runs the
pipeline. The one deliberate exception is the workspace header's **Re-investigate** action: it
takes the currently open investigation's target URL and submits it as a genuinely new investigation
(`?url=`), which always gets a new id and is added to history alongside the original — the two are
independent records, not an overwrite, which is what would let a future milestone compare
infrastructure across two points in time for the same target.

The persistent header above the tabs also carries a compact **Snapshot** row
(`investigation-snapshot.tsx` — infrastructure node/relationship/finding/evidence-source counts and
report status, every value read from already-fetched state, nothing estimated) and a **Quick
actions** menu (`investigation-quick-actions.tsx`) collecting the workspace's common actions in one
place — Copy target, Copy investigation ID, Copy investigation summary, Focus target in graph,
Re-investigate, Compare, Generate report — each calling the exact same handler the rest of the
workspace already uses, never a second implementation. `Cmd`/`Ctrl`+`Shift`+`C` copies the
investigation ID from anywhere in the workspace, reusing the header's own `CopyButton` and its icon-
swap feedback rather than a separate copy path.

Once an investigation is loaded, its content is organized into tabs — switching tabs is local
component state, never a refetch:

- **Overview** — target/verdict/score (in the persistent header above the tabs), a partial-evidence
  notice if applicable, observed-evidence strip, a **Risk factors** breakdown
  (`risk-breakdown.tsx` — findings tallied by severity, evidence tallied by source, both reusing
  `lib/evidence-view.ts`'s existing helpers), the top 1–2 findings with a link to the full list,
  a node/edge/related-domain count teaser linking to the full graph, an evidence-count-plus-provider-
  availability teaser linking to Evidence, a model-status-plus-coverage teaser linking to Assessment,
  "why it was flagged", and the compact model-evidence metrics. Risk factors is explicitly *not* the
  future ML fusion model's per-model contribution breakdown — that model isn't deployed yet (see
  `InvestigationDiagnostics.modelLatencyStatus`) — it's a plain count over real, already-structured
  data, labeled as such. Deliberately not a re-render of the other tabs.
- **Findings** — the full ranked findings list. Each finding's **Supporting Evidence** section (see
  the Evidence & Assessment Center below) shows every evidence item's real source, observed/derived
  tag, and observation timestamp, plus a **View on graph** action wherever that evidence actually
  corresponds to a graph node or relationship.
- **Infrastructure** — the full interactive graph workspace (see the graph note below), including
  node click *and* edge click: selecting a node opens the **Node Inspector** (type/value,
  first/last observed, incoming/outgoing relationship counts kept separate — never a combined
  count — suspicious-relationship count, and the real evidence sources backing its relationships);
  selecting a relationship opens the **Relationship Inspector**, a forensic evidence panel with a
  source → relation → target diagram, Type/Source/First observed/Last observed straight from the
  edge's real fields, and certificate evidence (issuer/certificate id/SAN count) when the
  relationship actually involves one. Both panels show "Not available" for a genuinely absent field
  rather than inventing one, and each also surfaces the OTHER side of the same cross-reference
  evidence already carries: the Node Inspector's **Related findings** lists findings whose evidence
  cites this exact node (`entityId`) — clicking one switches to Findings and expands it — and the
  Relationship Inspector's **Related evidence** lists evidence citing this exact edge
  (`relationshipId`), rendered with the same rows the Findings tab uses. Both read only the wire
  contract's existing cross-reference fields — never an inferred relationship — and show "Not
  available" rather than disappearing when a node/edge genuinely has none. From the Node Inspector: **Focus** de-emphasizes everything except the
  target and the selected node while keeping their connecting edges visible; **1-hop** shows only
  the selected node's direct neighbourhood; **Show path to target** highlights the shortest
  *observed* path (a single breadth-first search over real edges — nothing more elaborate) from the
  target to the selected node; a **direction filter** (Both/In/Out) scopes which of the node's own
  relationships count for these views. None of this ever recomputes the graph's dagre layout —
  selecting, focusing, or filtering only changes what's drawn, never where anything sits (see
  `lib/graph-relationships.ts` and `layoutNodes`'s doc comment in `infrastructure-graph.tsx`). A
  dedicated **target focus** control (distinct from the generic fit-view button) re-centers the
  camera on the target domain node specifically; **Reset view** restores every node/edge, the
  default camera, and default filters without ever re-running backend enrichment.
- **Evidence** — an **evidence explorer** (every evidence item across every finding, filterable by
  source and searchable — see the Evidence & Assessment Center below) above the existing technical
  evidence, semantic signals, an **evidence timeline** (chronological infrastructure observations
  derived from fields the result already has — registration date, certificate issuance, this
  investigation's own submit/complete time; an event is only ever shown because a real timestamp
  backs it, never with a placeholder "unavailable" time, and links back to the graph entity it's
  about where one exists), and a collapsible **diagnostics** panel (real, measured per-provider
  latency, graph-construction time, total investigation latency, and an honest "Not deployed" for
  model latency — see `backend/README.md`).
- **Assessment** — the Evidence & Assessment Center's structured summary view; see below.
- **Report** — shows an existing report's status if one was already generated for this
  investigation (via the real `/reports` list, filtered by investigation id), or the generation
  control if not. Report-building logic itself lives only in `ReportPanel`/`ReportBuilder` — never
  duplicated here.

**Graph data integrity.** `lib/graph-layout.ts`'s `sanitizeGraph` filters out duplicate node/edge
ids and dangling edges (an edge referencing a node id not present in `nodes`) before anything
reaches dagre/React Flow, and reports what it dropped. When it drops anything, the graph panel
shows a small "Invalid relationship data" notice instead of crashing the investigation page —
malformed backend data degrades a single panel, never the whole workspace.

## Investigation comparison

`/investigate/compare` (`InvestigationCompareWorkflow`, `src/components/investigation/investigation-compare.tsx`)
is a basic two-investigation comparison for the **same target only** — not a general multi-target
analytics screen. The entry point is the **Compare** button in an opened investigation's header,
which routes to `/investigate/compare?a=<id>`; with only `a` set, the page is a picker listing other
investigations of the same target domain from history (`useInvestigationsList`, filtered
client-side by `targetDomain`); picking one routes to `?a=<id>&b=<id>` and renders the comparison.

The comparison itself is fetched from the real backend endpoint,
`GET /investigations/{id}/compare/{other_id}` (`useCompareInvestigations`,
`HttpInvestigationService.compareInvestigations`) — the diff is computed once, server-side, by
canonical node/edge id, never recomputed or reinterpreted on the frontend. If the two investigations
are of different domains, the backend rejects with `TARGET_MISMATCH` and the exact message
"Investigation comparison is only available for the same target." — surfaced verbatim, never
swallowed or rephrased. **In mock mode** (no backend configured), `MockInvestigationService` computes
the same diff client-side via `lib/investigation-comparison.ts`'s `compareInvestigationResults` — a
line-for-line mirror of the backend's `compare_investigations` algorithm, kept only because there is
no mock comparison endpoint to call, not as a second source of truth for the algorithm itself.

The comparison screen shows the target, earlier/later investigation date-times, a summary line (e.g.
"+ 2 nodes / + 3 relationships / - 1 relationship", or "No observed infrastructure changes" when the
diff is empty), four sections — New/Removed Infrastructure, New/Removed Relationships — each item an
expandable disclosure revealing the real underlying node/edge fields (type, evidence source,
first-observed timestamp), and a **comparison graph** that reuses the exact same
`InfrastructureGraph`/`InfrastructureGraphCanvas` components the investigation workspace uses, in a
new `comparisonMode` that colors nodes/edges by `CHANGE STATUS` — new (emerald), removed (rose,
dashed), unchanged (neutral) — explicitly labeled as change status, never as a threat/severity
signal; the comparison graph is the union of the *later* investigation's full graph with whatever
the diff reports as `removed` (the later graph already contains every `new`/`unchanged` entity, so no
third graph fetch is needed). An **evidence timeline** below it is derived entirely client-side from
`addedNodes` that carry a real `firstSeen` — never a fabricated "removed at" event, since no real
removal timestamp exists to report.

**This shows observed infrastructure differences only. It does not determine whether a change is
malicious.** That sentence appears verbatim on the comparison screen itself.

**Limitations.** There is no dedicated "export comparison" report — the existing report engine
builds a report from a single `InvestigationResult`, and extending it to a two-investigation diff
would mean a second report engine, which this milestone deliberately does not build. Comparison is
UI-only for now. It also inherits the product's existing session-persistence limitation: both
repositories are in-memory and process-local, so a comparison is only ever possible between two
investigations still held in the current backend process's memory (or, in mock mode, the current
browser tab's client-side cache).

## Evidence & Assessment Center

Makes the evidence chain a finding actually rests on explicit and navigable:

```
FINDING → EVIDENCE → GRAPH ENTITY / RELATIONSHIP → SOURCE → TIMESTAMP
```

The analyst should never have to trust an unexplained number — every value on this path traces back
to a real field somewhere in the investigation's own structured data. **The Evidence & Assessment
Center does not independently infer maliciousness; it organizes and exposes structured investigation
evidence.**

**`Evidence` extension.** `types/investigation.ts`'s `Evidence` gained four optional fields mirroring
the backend's (`backend/README.md`'s "Evidence & Assessment Center"): `id` (deterministic —
`"FS-001-EV-1"`, stable across identical re-runs), `observedAt` (a point-in-time provider
observation), `entityId`/`relationshipId` (cross-references to the exact `InfrastructureNode`/
`InfrastructureEdge` id this evidence is actually about, when one exists). None of `first_seen`/
`last_seen` are duplicated onto evidence itself — once `entityId`/`relationshipId` identifies the
graph entity, that entity's own timestamps already carry the range.

**Source display mapping.** `lib/evidence-source.ts`'s `sourceLabel`/`SOURCE_LABEL` is the single,
canonical place an internal source id (`"dns"`, `"rdap"`, `"certificate_transparency"`, `"asn"`,
`"target"`, `"derived-from-observation"`, plus the two evidence-only sources `"url_semantics"` and
`"model"`) becomes a display label (`"DNS"`, `"RDAP"`, `"Certificate Transparency"`, ...). Shared by
the infrastructure graph's Node/Relationship Inspector, investigation comparison, the Evidence
Explorer, the finding support matrix, and the diagnostics panel's provider labels — the same source
never reads differently in two places. `isDerivedSource` is the one function that answers "was this
directly observed, or derived by comparing separately-observed facts" (§ Observed vs. derived below).

**Finding → Evidence navigation.** Every finding's evidence (`components/investigation/evidence-list.tsx`)
shows its real source (as a small "Observed" / "Derived" tag, never just a color), its observed
timestamp when one exists, and — when `entityId`/`relationshipId` is set **and** the current
investigation's graph actually contains that id — a **View on graph** action. `lib/evidence-view.ts`'s
`resolveGraphReference` is the one place that lookup happens; if the id genuinely isn't present in
the current graph, the row shows "Referenced entity not found in this graph" instead of a dead link
— a controlled degrade, never a crash (this is a defensive check for a cross-graph reference, not a
case that occurs for the graph a finding's own investigation actually produced).

**Evidence → Graph navigation.** Clicking **View on graph** — from a finding's evidence, the Evidence
Explorer, or the evidence timeline — calls a single handler in `investigate-workflow.tsx` that
switches to the Infrastructure tab and passes the infrastructure graph a `GraphFocusRequest`
(`components/investigation/infrastructure-graph.tsx`): a one-shot `{kind, id, requestId}` that a
`useEffect` inside the graph canvas applies once — selecting the node/edge (if it still exists in the
current graph) and calling React Flow's `fitView` on it — then reports back so the request never
re-fires. This is the one place in the graph component that legitimately needs a real effect (it
crosses the parent/child boundary and drives an imperative React Flow call); everywhere else in the
graph, selection/focus/filter state is still derived without ever re-running dagre layout — see
"Investigation workspace & history" above.

**Evidence Explorer** (`components/investigation/evidence-explorer.tsx`, the Evidence tab). Every
evidence item across every finding, flattened, grouped back under its finding, with a source filter
(All/DNS/RDAP/Certificate Transparency/ASN/Target/Derived) and a small search box (matches domain,
IP, ASN, certificate id, finding id, or source — all client-side, over data the investigation already
returned; no search infrastructure).

**Observed vs. derived.** Every evidence row and every graph relationship visually distinguishes an
`"OBSERVED"` fact (reported directly by a provider) from a `"DERIVED"` one (computed by comparing
separately-observed facts — currently only `structurally_identical_to`/its supporting `related_domain`
evidence). The graph edge or evidence item is equally real either way; this only distinguishes *how*
it was established, and is never conflated with severity — a distinct small tag, not a color repurposed
from the severity palette.

**Assessment Center** (`components/investigation/assessment-tab.tsx`, the Assessment tab) — a
structured view over data the investigation already returned, **not a new ML risk engine**:
- **Assessment state** — `"Experimental"` (today, always, since `isMock` is always `true`) with the
  exact required copy: *"The current assessment models are under development and have not yet been
  validated as the final hybrid detector."*
- **Investigation summary** — real counts only: observed evidence, findings, infrastructure
  (nodes/relationships), graph context (Limited/Medium/Dense, from the same `graphContextStrength`
  the rest of the product already uses).
- **Evidence coverage** — the real `evidenceCoverage` percentage, shown alongside real per-provider
  Available/Unavailable states (`lib/evidence-view.ts`'s `providerAvailability`, straight from
  `diagnostics.providers[].success`) and real per-provider timing — never reduced to a single
  percentage with no way to see which source actually failed.
- **Evidence counts** — total, and by source (`evidenceCounts`).
- **Finding support matrix** — for each finding, the real evidence (type + source) that supports it
  (`findingSupportMatrix`) — generated only from real finding/evidence relationships, never an
  inferred one.

No component on this tab computes a score, a confidence value, or a "relationship strength" — every
number is either copied directly from the investigation result or a straightforward count/grouping
over its own evidence list, computed once per investigation via `useMemo` (`lib/evidence-view.ts`)
rather than re-walked on every render.

**Report consistency.** The report reads the exact same `Evidence` objects (backend: `ReportBuilder`
copies `finding.evidence` unchanged; mock: `lib/report-builder.ts` does the same) — there is no
second evidence-generation path anywhere in the product. What's visible in Investigation, Assessment,
and Report always traces back to the same domain objects.

**Accessibility.** Evidence filter buttons and the search box are native `<button>`/`<input>`
elements (keyboard-operable, no custom focus handling needed); the search input carries an explicit
`aria-label`; every "View on graph" action is a real button, not a styled `<div>`; the
observed/derived tag and provider-availability states always pair an icon/text label with color,
never color alone.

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

## Settings & preferences

`/settings` (General / Investigation / Graph / Reports / About) is backed by one centralized,
versioned client preference model — `src/lib/preferences.ts` (a typed `Preferences` object,
`preferencesVersion`, one `localStorage` key) plus `src/hooks/use-preferences.tsx` (the reactive
provider/hook every setting reads and writes through). There is no "Save" button — every change
persists immediately. A missing key, unreadable storage, invalid JSON, or an unrecognized
`preferencesVersion` all fall back to documented defaults per-field, never a crash or a
half-applied preference.

Every setting genuinely changes behavior — nothing here is a decorative control:

- **Theme** delegates entirely to `next-themes` (the same system the header's theme toggle already
  uses); it isn't a second theme store.
- **Default landing behavior**, **auto-focus**, and **remember last input** affect the
  `/investigate` landing page (scroll target and the URL field's initial value/focus).
- **Density** overrides `Card`'s own `--card-spacing` custom property under
  `[data-density="compact"]` (see `globals.css`) — a real, but deliberately narrow, effect: it
  tightens card padding across the app, not every hardcoded list-row's spacing.
- **Post-investigation tab**, **re-investigation confirmation**, and **history/report-library
  sort** wire into `investigate-workflow.tsx`, `investigation-workspace.tsx`, and
  `reports-library.tsx`'s existing state — no second tab/sort system.
- **Graph defaults** (view, direction, auto-fit, relationship provenance, node labels) parameterize
  `infrastructure-graph.tsx`'s existing View/Direction controls and edge/node label rendering.
- **Report post-generation behavior** makes `ReportPanel`'s post-success navigation conditional
  (open the report's preview page, or stay put with a "View report" affordance).
- **About** shows the real application version (`package.json`, via `resolveJsonModule`) and, on
  request only (a manual "Check again", never automatic), the real backend's `/health` response
  (Operational/Unavailable/environment/version). It deliberately does **not** claim a per-provider
  "enrichment mode" status or link to a GitHub/docs site — the backend's health endpoint doesn't
  expose the former, and no such URLs are configured anywhere in this repo; inventing either would
  be worse than omitting them.

**Keyboard shortcuts** (Settings → General) is the master switch for the whole keyboard-driven
workflow described below — see "Keyboard-driven workflow".

## Keyboard-driven workflow

PhishScan is built to be run end-to-end from the keyboard — submitting a URL, moving through
findings, exploring the infrastructure graph, generating and opening a report — without reaching
for the mouse. Two things make this one coherent system rather than a pile of one-off handlers:

- **One command registry, one dispatcher.** Every discrete action (navigate somewhere, generate a
  report, fit the graph, focus target) is a command in `src/hooks/use-command-registry.tsx`,
  registered only by the component that actually owns it and only while it's genuinely executable.
  `src/components/command-palette/global-shortcuts.tsx` is the single keydown listener that
  resolves a keypress against that same registry — a `G` chord (`G` then `I`/`R`/`T`/`S`/`A` →
  Investigate/Reports/Intelligence/Settings/About), `N` (new investigation — `/` deliberately keeps
  its long-standing "focus the nearest search field" meaning instead of being repurposed, so an
  existing behavior never regresses), an open investigation's own `G`/`F`/`E`/`R` (Infrastructure/Findings/
  Evidence/Report — each also keeps its original digit as a display-only `altShortcut` fallback),
  `C` (Compare), `Cmd`/`Ctrl`+`Shift`+`C` (copy the investigation id — the one recognized modifier
  combo, checked before every other shortcut), `?` for the shortcuts overlay, and every other
  single-character shortcut a currently-mounted component has registered. A context can claim a bare
  key for itself — an open investigation's `G` always wins over starting a new chord — so the same
  key means one obvious thing at a time; only one thing may claim a given bare letter at once (see
  `report-panel.tsx`'s doc comment on why its own "Generate report" deliberately has no letter
  shortcut of its own). The command palette (`Cmd`/`Ctrl`+`K`) reads from the identical registry, so
  it can never show or run something that isn't currently available — grouped by command group, so
  Workspace/Navigation/Reports and an open investigation's own search results (see below) each get
  their own visible section rather than one long flat list.
- **The Investigation Command Center is the same registry, not a second search system.** While an
  investigation is open, `lib/investigation-search.ts` builds one plain `Command` per searchable
  entity — the target/investigation id, every finding, every infrastructure node, every
  relationship, and every evidence source actually present — registered the same way the tab-jump
  commands are. Opening `Cmd`/`Ctrl`+`K` and typing therefore searches the *currently loaded*
  investigation's real data, grouped by type (Findings/Infrastructure/Relationships/Evidence);
  selecting a finding switches to Findings and expands it, a node/relationship switches to
  Infrastructure and focuses it, and an evidence source switches to Evidence — nothing here is a
  fabricated search result.
- **One roving-list model for continuous navigation.** J/K/Home/End/Enter through Findings,
  Evidence, investigation history, the reports library, and the comparison picker all share
  `src/hooks/use-roving-list.ts` — the same roving-`tabindex` pattern `InvestigationTabBar` already
  used for the workspace tab strip, generalized once rather than hand-rolled five times. Every key
  it (or a caller's own extra binding, like Evidence's `C` to copy) actually handles stops
  propagation as well as calling `preventDefault`, so it can never also reach the window-level
  dispatcher above and double-fire as an unrelated global command sharing the same letter. The
  infrastructure graph has its own keyboard model instead (J/K through every visible node in the
  graph's own deterministic order, arrow keys along real graph adjacency, `Enter`/`E` to inspect a
  node/relationship, `F`/`T`/`1`/`2`/`3` for fit/target/view — see `infrastructure-graph.tsx`),
  since graph traversal genuinely isn't a flat list; it never reruns the graph's dagre layout, and
  selecting a node by keyboard produces exactly the same inspector state as clicking it.

Everything above respects Settings → General → "Keyboard shortcuts" (default on) — disabling it
turns off every contextual/global shortcut while leaving ordinary typing, the browser's own
shortcuts, and the command palette itself untouched. Press `?` anywhere for the full, live list of
what currently works, grouped by where it applies (the same list is also in Settings → General's
"Keyboard shortcuts reference" disclosure) — both render from the registry plus one small static
list of the continuous-navigation keys (`src/lib/keyboard-shortcuts.ts`), never a separately
maintained copy.

## Persistence

Investigation history and generated reports are stored in SQLite
(`PHISHSCAN_PERSISTENCE=sqlite`, the default), so they survive a backend
restart. The durable representation is each domain object's own Pydantic
JSON — `Investigation` and `SecurityReport` — written through the existing
`InvestigationRepository`/`ReportRepository` boundary, so nothing above the
repository layer knows or cares which implementation is active. There is no
ORM and no migration framework: the schema is a single key/value table
(`repositories/sqlite_store.py`), created idempotently, and `sqlite3` is in
the Python standard library so this adds no dependency.

Set `PHISHSCAN_PERSISTENCE=memory` for a stateless deployment; the backend
test suite forces that mode so tests never touch a real database file.

In the composed stack the database lives on the named `phishscan-data`
volume at `/app/var/phishscan.db` — `podman-compose down` keeps it,
removing the volume deletes it.

**Mock mode is separate.** The frontend's built-in client-side engine
(no `NEXT_PUBLIC_API_BASE_URL`) keeps investigations in memory for the
lifetime of the page, and always has — a reload clears them. That is a
property of the demo engine, not of the backend.

## A couple of things worth knowing

- **The infrastructure graph** (`components/investigation/infrastructure-graph.tsx`) is a real, interactive React Flow canvas, not an illustration. Node types (domain/IP/ASN/registrar/nameserver/TLS certificate) and edge relations (`resolves_to`, `announced_by`, `registered_with`, `delegated_to`, `presents_cert`, `shares_san`, `structurally_identical_to`) are the backend's actual `NodeType`/`EdgeType` enum values verbatim — the frontend no longer translates them through a separate wire vocabulary (see "Backend/frontend contract" below). Click a node for the Node Inspector, click an edge for the Relationship Inspector — see "Investigation workspace & history" above for what each shows. The same canvas (and, in `comparisonMode`, the same components again) powers the homepage preview (mock demonstration data), the example-investigation section, the full investigate page, and the comparison page — just with different sizing, controls, and coloring enabled.
- **Timestamp semantics — never mixed.** `createdAt` (investigation tracking record) is when the *job* was created; `submittedAt`/`completedAt` (on the result) are when analysis started/finished; a node/edge's `firstSeen`/`lastSeen` are when *that entity's evidence* was actually observed (see `backend/README.md`'s "Infrastructure graph" → "Timestamps"); a certificate's `issuedAt`/`expiresAt` (in its metadata) are the certificate's own validity window, unrelated to when this system observed it. The **graph** (Node/Relationship Inspector) reads `firstSeen`/`lastSeen`. The **evidence timeline** (Evidence tab) reads whichever real timestamps a completed result actually has. The **comparison timeline** reads only `addedNodes[].firstSeen` — never a fabricated "removed at" time, since no real one exists. `retrievedAt`-style provider-call timing is never presented as a creation or registration date anywhere in the UI.
- **Session-lived persistence.** Both the investigation and report repositories are in-memory and process-local on the backend (and, in mock mode, held only in the current browser tab) — restarting the backend, or reloading the mock service's tab, loses all history, reports, and therefore anything a comparison could reference. There is still no database in this build.
- **Backend/frontend contract:** `src/types/investigation.ts`'s `InfrastructureNodeType`/`InfrastructureRelation` and the backend's `domain.infrastructure.enums.NodeType`/`EdgeType` are the same vocabulary by construction, not just by convention — a prior lossy translation layer (`NODE_TYPE_WIRE_VALUE`/`EDGE_TYPE_WIRE_VALUE`) used to relabel real directed relationships (e.g. an IP's `ANNOUNCED_BY` an ASN) as same-type sibling relationships (`"shares_asn"`) on the wire, which didn't describe what actually happened. It's been removed; the API now serializes `node.type.value`/`edge.type.value` directly, and `backend/tests/test_api_investigations.py` asserts every emitted node/edge type is literally a member of the domain enum, so the two sides can't drift again silently.
- **Model status:** the current GraphSAGE and Transformer branches are experimental and not yet fused into the live detection API. Wherever a result's risk score, model confidence, or signal strengths are shown, `components/investigation/model-status-badge.tsx` marks them "Model assessment · Experimental" if the result is mock-derived (`isMock: true`) — which is every result today, even when the backend is doing real DNS/RDAP/certificate-transparency/ASN lookups underneath. Infrastructure evidence and the graph it produces can be real independent of that flag.
- **Dev-mode quirk:** under `next dev` (Turbopack), hard-loading `/investigate?url=...` directly — as opposed to typing a URL and clicking Investigate — can occasionally get stuck on the loading state. It's isolated to that one navigation path in Turbopack's dev server; the normal in-app flow and `next build && next start` are both unaffected. Worth re-checking against newer Next.js releases.
- **Honest in-progress state.** `InvestigationLoading` (the "Investigating…" card shown while a submission is in flight) no longer paces a fabricated "Resolving infrastructure / Analyzing certificates / ..." checklist against a fixed timer. That pacing was only ever honest for `MockInvestigationService`'s own known, fixed delay — the component has no way to know whether mock or the real backend is running, and a real backend's DNS/RDAP/CT/ASN calls each take a genuinely unpredictable amount of time (seconds, sometimes — CT lookups in particular). It now shows a neutral "Investigating {target}" state with a real elapsed-seconds counter — the one thing that state can say honestly.
