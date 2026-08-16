# PhishScan backend

The investigation API behind PhishScan. It's a FastAPI service that takes a URL, runs it through a
pipeline (normalize → enrich → build an infrastructure graph → score → generate findings), and
returns a fully-typed result that matches the frontend's domain model exactly.

Infrastructure enrichment — DNS, domain registration, certificate transparency, network ownership —
can run against real, live providers or a deterministic mock, switched with one setting (see
"Enrichment" below). Detection is a different story: the semantic, graph, and fusion models that
actually produce a verdict and risk score are still deterministic mocks in this build, regardless
of that switch. There's no trained ML behind the scores yet, and every response says so plainly
(`"isMock": true`), live enrichment or not. What's real either way is the architecture — the
pipeline shape, the provider/detector interfaces, the API contract, the error handling. Swapping a
mock detector for a trained model later means writing a new class against an existing interface;
nothing about the orchestrator, the API layer, or the response shape has to change.

## Stack

FastAPI · Pydantic v2 · pydantic-settings · uvicorn · httpx · dnspython · pytest · mypy (strict) · ruff

## Running it

```bash
python -m venv .venv
source .venv/bin/activate       # .venv\Scripts\activate on Windows
pip install -r requirements-dev.txt

cp .env.example .env            # optional — sensible defaults work with no .env at all

uvicorn app.main:app --app-dir src --reload
```

Then visit [http://localhost:8000/docs](http://localhost:8000/docs) for interactive OpenAPI docs,
or [http://localhost:8000/api/v1/health](http://localhost:8000/api/v1/health) for a liveness check.

That runs with `PHISHSCAN_ENRICHMENT_MODE=mock` (the default), fully offline, no network access at
all. Real enrichment doesn't need any API keys or paid services either — see "Enrichment" below.
The four `PHISHSCAN_*_API_KEY` settings in `.env.example` are placeholders for a future provider
that does need one; none of the ones wired up so far do.

### Tests, types, lint

```bash
python -m pytest          # 190 tests, all offline and deterministic — real providers are tested
                           # against mocked DNS/HTTP boundaries, never a live network (see "Enrichment")
python -m mypy src        # strict mode
python -m ruff check .
```

## API surface

Three endpoints, all under `/api/v1`:

| Method | Path                          | Purpose                                             |
|--------|-------------------------------|------------------------------------------------------|
| GET    | `/health`                     | Liveness/readiness check                              |
| POST   | `/investigations`              | Run the full pipeline against a URL, synchronously   |
| GET    | `/investigations/{id}`         | Look up a previously completed investigation          |

`POST /investigations` takes `{"url": "https://example.com"}` and returns the full
`InvestigationResult` — verdict, risk score, confidence, evidence coverage, findings, the
infrastructure graph, DNS/certificate/registrar data, related domains, and more. Failures come
back as `{"error": {"code": "...", "message": "..."}}`, never a stack trace.

Full request/response schemas, example payloads, and failure modes are in the generated docs at
`/docs` (Swagger UI) and `/redoc`.

## How it's put together

```
src/domain/            the model — enums, InvestigationResult, Finding/Evidence, the infrastructure
                        graph, detection signals. No knowledge of HTTP, providers, or persistence.
                        infrastructure/canonicalize.py + identity.py: pure normalization and
                        deterministic node/edge ID rules — see "Infrastructure graph" below.
                        infrastructure/snapshot.py: the GraphSnapshot a future GraphSAGE step consumes.
src/providers/          DnsProvider, RdapProvider, CertificateTransparencyProvider, AsnProvider —
                        abstract interfaces, each with a mock implementation and a real one
                        (resolver.py, client.py, crt_sh.py, client.py). Nothing above this layer
                        knows or cares which is behind the interface. source.py, errors.py, and
                        http.py hold what every real provider shares: source-attribution metadata,
                        a typed error vocabulary, and a retry-with-backoff GET helper.
src/services/
  enrichment/            runs the providers concurrently, degrades gracefully if one fails, logs
                         investigation_id/provider/duration/success/error_code for every call
  graph/                 builder.py turns enrichment into a canonical InfrastructureGraph, never
                         calling a provider itself; context.py computes GraphContext (how much
                         structure exists to reason over) from the graph alone
  detection/             SemanticDetector / GraphDetector / FusionDetector interfaces + mocks.
                         Fusion's graph_weight scales with graph context — a sparse graph never
                         gets to vote as heavily as a rich one, even in this mock build.
  findings/              turns structured evidence into human-readable Findings via deterministic
                         rules — no LLM, no free text generation
  investigation/         normalize_url() + the orchestrator that wires everything above together
src/repositories/       InvestigationRepository interface + an in-memory implementation
src/api/                 request/response schemas (camelCase over the wire), route handlers,
                         exception → HTTP error mapping
src/app/                 composition root (dependencies.py) and the FastAPI app factory (main.py)
src/mocks/               shared deterministic mock data generation (seeded by hostname)
src/config/              environment-based settings (pydantic-settings)
tests/                   190 tests: URL normalization, canonicalization, graph construction, graph
                         context, graph snapshots, finding generation, fusion weighting,
                         orchestration, the API layer, CT latency/resilience, and every real
                         provider's parsing and error handling against a mocked DNS/HTTP boundary
```

`app/dependencies.py` is the only file that imports a concrete provider or detector implementation
— everything else depends on the abstract interfaces in `providers/*/interface.py` and
`services/detection/*.py`. `get_dns_provider()`, `get_rdap_provider()`, `get_certificate_provider()`,
and `get_asn_provider()` are the four functions that switch between mock and real based on
`PHISHSCAN_ENRICHMENT_MODE` — that's the entire surface a future real detector would touch too.

## Enrichment

`PHISHSCAN_ENRICHMENT_MODE` (see `.env.example`) picks between two complete, interface-compatible
sets of providers:

- `mock` (the default) — deterministic, fabricated, fully offline. What every test, the frontend's
  demo flow, and CI run against.
- `real` — live DNS resolution, RDAP registration lookup, crt.sh certificate transparency search,
  and a Team Cymru ASN lookup. Makes real network requests on every investigation.

```bash
PHISHSCAN_ENRICHMENT_MODE=real uvicorn app.main:app --app-dir src
```

**DNS.** `providers/dns/resolver.py` resolves A, AAAA, NS, MX, and TXT for the normalized hostname
only, never an arbitrary URL and never anything pulled from a submitted page, using
[dnspython](https://www.dnspython.org/)'s async resolver. Each record type is resolved
independently, so a missing AAAA or a timed-out TXT query doesn't stop the others from coming
back. NXDOMAIN (the name genuinely doesn't exist) is treated as a normal, empty result rather than
an error — only every single record type timing out counts as a real provider failure.

**RDAP.** `providers/rdap/client.py` deliberately isn't legacy WHOIS. It follows the standards-based
bootstrap mechanism from [RFC 7484](https://www.rfc-editor.org/rfc/rfc7484): fetch IANA's published
TLD-to-RDAP-server registry (`data.iana.org/rdap/dns.json`, cached in memory once per process
rather than hard-coding any one registry's server), then query whichever server IANA says is
actually responsible for the target's TLD. Registrar, creation/expiration/update dates,
nameservers, and status codes all come back structured. Registrant and organization details go
through the same path but are redacted by almost every registrar in practice these days (GDPR), so
expect `null` there more often than not — that's the honest answer, not a bug.

**Certificate transparency.** `providers/ct/crt_sh.py` queries
[crt.sh](https://crt.sh/)'s JSON search API for the hostname, aggregates SAN entries across its
most recent logged certificates with duplicates removed, and picks whichever certificate is
current and unexpired to report in detail. SAN entries other than the hostname itself become
`related_domains` — the same field the mock provider has always populated, which is exactly what
lets the graph builder draw `shares_san` and `structurally_identical_to` edges to sibling domains
with no change on the graph side at all (see "Infrastructure graph" below). One limitation worth
being explicit about, because it shapes how a `null` result should be read: crt.sh only ever sees
certificates that were submitted to a public CT log, which in practice means CA-issued
certificates. A genuinely self-signed certificate is essentially never logged, so **the absence of
certificate transparency evidence does not mean the absence of TLS** — `certificate: null` means
"no usable CT evidence was available from crt.sh," full stop. It doesn't mean this domain has no
TLS, and it doesn't mean this domain uses a self-signed certificate; those two are indistinguishable
from a CT log's point of view, and this system doesn't pretend otherwise.

**ASN.** `providers/asn/client.py` uses
[Team Cymru](https://team-cymru.com/community-services/ip-asn-mapping/)'s free, unauthenticated
DNS-based IP-to-ASN service (two plain TXT queries) rather than MaxMind. It's the simpler option
for a first real implementation — no account, no license key, no local database file to keep
updated. `AsnProvider` is still the abstraction `EnrichmentService` depends on, so a MaxMind-backed
implementation, or anything else, can be dropped in later without touching what's above it.
Supports IPv4 and IPv6, though it doesn't represent multi-origin/anycast prefixes announced by more
than one ASN at once — it just reports whichever origin comes back first.

**How failures are handled.** Every provider raises a typed `ProviderError` rather than letting an
unclassified exception escape — see `providers/errors.py` for the full code list
(`DNS_TIMEOUT`, `RDAP_NOT_FOUND`, `CT_UNAVAILABLE`, `ASN_LOOKUP_FAILED`, and so on). `EnrichmentService`
catches every one of those, and any other exception as a fallback, and degrades that single field
to `null` instead of failing the whole investigation. That's currently a uniform, fail-open policy
across all four providers, DNS included. Every call, success or failure, gets logged with
`investigation_id`, `provider`, `duration_ms`, `success`, and `error_code` where applicable, so a
real deployment can reconstruct an end-to-end latency picture from logs alone without any extra
instrumentation.

**Being polite about it.** These are free, public services with no formal uptime guarantee, and
this project treats them accordingly. Every HTTP request carries an identifying `User-Agent`
(`providers/http.py`) and goes through a shared, bounded retry helper. For DNS, RDAP, and the IANA
bootstrap fetch, that means up to three attempts with exponential backoff, retrying on timeouts,
connection errors, HTTP 429, and any 5xx; other 4xx responses aren't retried, since those are the
server's definitive answer rather than a "try again in a moment" signal.
`PHISHSCAN_PROVIDER_TIMEOUT_SECONDS` (default 5s) bounds every individual DNS query and HTTP
request for those three. Each investigation makes exactly one request per provider — four total,
plus one IANA bootstrap fetch that's cached after the first — nothing here polls, crawls, or loops.

**Certificate transparency latency.** crt.sh gets a deliberately tighter, separate policy from the
other three providers — see below for why. Bounded exponential backoff with jitter runs between
attempts, and retries only fire for the narrow "upstream is having a bad moment" set — HTTP 502,
503, 504, and 429 — not the broad 5xx catch-all the other providers use; a 500 (Internal Server
Error) is far more likely to mean "this will never succeed" than "try again," so it isn't retried.
The three knobs (`.env.example`, all under `PHISHSCAN_CT_*`):

| Setting | Default | What it bounds |
|---|---|---|
| `PHISHSCAN_CT_REQUEST_TIMEOUT_SECONDS` | `3.0` | one HTTP request to crt.sh |
| `PHISHSCAN_CT_MAX_ATTEMPTS` | `2` | attempts within the budget below |
| `PHISHSCAN_CT_TIME_BUDGET_SECONDS` | `6.0` | the **entire** CT lookup, all attempts and backoff included |

The time budget is the actual guarantee, not the per-attempt numbers: it's enforced with
`asyncio.wait_for` wrapped around the whole fetch, so even a handler that's merely slow (rather
than cleanly timing out) gets cut off once the budget elapses, regardless of how the attempt count
and backoff add up. This exists because crt.sh was observed being genuinely unstable while this was
built — periods of `502`/`503` and outright connection failures, more than once — and an earlier,
less-bounded retry policy (three attempts at the shared 5s provider timeout, plus backoff) let a
struggling crt.sh add 20+ seconds to an investigation's total latency. Since DNS, RDAP, and CT run
concurrently (see `EnrichmentService.enrich`), a slow CT lookup used to dominate the *entire*
investigation's wall-clock time even though DNS and RDAP had long since finished; capping CT's own
worst case at `ct_time_budget_seconds` caps its contribution to the same number, not a multiple of
it. A CT failure — of any kind, budget exceeded included — is exactly as non-fatal as any other
provider failure: DNS, RDAP, and ASN enrichment, graph construction, and the rest of the
investigation all proceed without it.

**Security.** The enrichment layer only ever asks *about* a hostname or IP over DNS, or queries a
fixed, hardcoded external service — crt.sh, the IANA bootstrap registry, whichever RDAP server IANA
names. It never opens an HTTP or TCP connection to whatever a target domain actually resolves to.
That boundary holds even if a malicious domain resolves to something internal, loopback, or a
cloud metadata address: DNS resolution learns the IP as a string, and the ASN provider just
formats that string into a DNS query to Team Cymru — it never connects to it. Nothing in this
backend renders a page, executes JavaScript, downloads a file, or follows a redirect on the target
site, in either mode. See "What this build deliberately does not do" below.

## Infrastructure graph

`GraphBuilder` (`services/graph/builder.py`) turns one investigation's `EnrichmentResult` into a
canonical `InfrastructureGraph` — canonical in the specific sense that node and edge identity is
**deterministic**, never a random ID: the same domain, IP, ASN, registrar, nameserver, or
certificate produces the same node ID every time it's observed, whether that's twice in one
investigation or once each across two different ones. That's what makes the graph a meaningful
input to a future GraphSAGE step rather than just a rendering of one API response — node identity
has to be stable across snapshots for embeddings to mean anything. The builder itself is pure: it
only reads the `EnrichmentResult` it's given, makes no network calls, and calls no provider.

```
Domain ──resolves-to──► IP ──announced-by──► ASN
  │
  ├──registered-with──► Registrar
  ├──delegated-to─────► Nameserver
  │
  └──presents-cert────► TLS Certificate ──shares-SAN──► Sibling Domain
                                 │
                                 └── (derived) Domain ──structurally-identical-to──► Sibling Domain
```

**Node types:** `domain`, `ip`, `asn`, `registrar`, `nameserver`, `tls_certificate` — the six this
build actually constructs. `html_hash` and `favicon_hash` exist in the type vocabulary for later
(content-hash-based clustering isn't part of the pipeline yet) but are never required and never
emitted here.

**Edge types:** `resolves_to`, `announced_by`, `registered_with`, `delegated_to`, `presents_cert`,
and `shares_san` are the six built directly from evidence — each one only exists if the
corresponding provider actually returned that specific fact (a `resolves_to` edge only exists
because DNS actually returned that IP; a `shares_san` edge only exists because a real certificate
listed that domain as a SAN). `structurally_identical_to` is the one derived edge: whenever a
certificate's SAN list connects the target domain to a sibling, the builder draws both the raw
`shares_san` evidence edge (certificate → sibling) *and* this higher-level inference edge (target
→ sibling) alongside it. That second edge is what `FindingEngine` and the API's `relatedDomains`
field already key off of — it's not optional scope creep, it's how "these two domains share
infrastructure" surfaces anywhere in the product today. No edge type beyond this committed set of
seven is ever constructed.

**Identity and canonicalization** (`domain/infrastructure/canonicalize.py` and `identity.py`):

| Entity | Node ID | Canonicalization |
|---|---|---|
| Domain | `domain:<canonical-domain>` | lowercased, trailing dot stripped, Unicode (IDN) labels normalized to punycode |
| IP | `ip:<canonical-ip>` | `ipaddress.ip_address(...).compressed` — IPv6 shorthand and full form match |
| ASN | `asn:<canonical-asn>` | digits extracted and re-prefixed — `"as 012345"` and `"AS12345"` match |
| Registrar | `registrar:<iana-id or slugified name>` | prefers RDAP's IANA Registrar ID; falls back to a conservatively slugified name — never fuzzy-matched, so two differently-named registrars are never merged |
| Nameserver | `nameserver:<canonical-domain>` | same rule as Domain — nameservers are hostnames |
| TLS Certificate | `certificate:<crt.sh id or issuer+serial hash>` | prefers crt.sh's own stable per-certificate ID; a serial number alone is only unique per-issuer, so the fallback always pairs it with the issuer |

A wildcard SAN (`*.example.com`) is recognized explicitly (`is_wildcard_san`) and is **never**
turned into a literal Domain node — it's evidence about a pattern, not an independently observed
domain, and the builder has no other signal (no crawl, no separate related-domain provider) to
confirm that pattern's base domain actually exists. It's recorded as `wildcard_sans` metadata on
the certificate node instead, still fully visible, just not asserted as a real domain node.

**Timestamps.** Every node/edge's `first_seen` is the relevant provider's own
`EnrichmentSource.retrieved_at` — when *this investigation* actually fetched that evidence — never
the graph-build instant. `last_seen` is left `null` unless there are genuinely two distinct
observation timestamps to report, which today is only true for certificates: a CT log's
`entry_timestamp` (`observed_at`) can meaningfully predate the moment we queried crt.sh
(`retrieved_at`), so the certificate node gets `first_seen = observed_at`,
`last_seen = retrieved_at`. Everywhere else, this system has exactly one observation per
investigation — there's no database yet, so there's no second observation to report — and
inventing a `last_seen` equal to `first_seen` would imply a repeat observation that never happened.
`retrieved_at` is explicitly *not* treated as a creation/registration timestamp anywhere; a
certificate's own `issued_at`/`expires_at` (its validity window) are kept as separate metadata,
distinct from when this system happened to observe it.

**Deduplication.** Nodes are keyed by their deterministic ID: building the graph never produces two
nodes for what canonicalizes to the same entity (two SAN entries that differ only in case, an IPv6
address observed in shorthand and full form, ...) — a second observation of the same entity merges
into the first (keeping the earliest `first_seen` / latest `last_seen`) rather than duplicating.
Edges are keyed by `(source, relation type, target)` for the same reason — the same relationship
observed twice collapses to one edge, never two.

**Sparse graph context** (`services/graph/context.py`, `GraphContextCalculator`) measures how much
there actually is to reason over: `node_count`, `edge_count`, `target_degree`, `neighbour_count`,
`neighbourhood_density`, `known_related_domains`, plus `strength` (a `limited`/`moderate`/`rich`
bucket) and `graph_context_strength` (the same read as a float in `[0, 1]`, for a numeric consumer
— most concretely, a future GraphSAGE input). Neither `strength` nor `graph_context_strength` is a
confidence value; both describe how much infrastructure was actually observed, never how safe the
result is. This is exactly the sparse-context-aware gate `FusionDetector` already uses to shrink
`graph_weight` when a domain simply hasn't been observed much — see `services/detection/fusion.py`.

**Partial enrichment.** The graph represents exactly what's known and nothing more: if CT is
unavailable, the DNS/RDAP/ASN-derived nodes are still there and there's simply no certificate node;
if ASN is unavailable, the IP node exists without an `announced_by` edge; if RDAP is unavailable,
the DNS-derived graph is still fully valid, just without a registrar; if DNS itself is unavailable,
no IP node is ever fabricated — not even from an ASN result that happens to carry an IP string,
since that string was never independently confirmed to be *this* domain's IP. In the limit, every
provider failing still produces a valid one-node graph (just the subject domain) rather than an
error.

**Graph snapshot** (`domain/infrastructure/snapshot.py`, `GraphSnapshot`) packages one
investigation's graph as a single immutable, serializable object — `investigation_id`,
`target_node_id` (always present as a node in the graph), `created_at`, the `InfrastructureGraph`,
and the `GraphContext` — the shape a future GraphSAGE training/inference step will actually consume.
No graph database is introduced for this; an in-memory domain object, built fresh per investigation,
is deliberately all this milestone adds.

## Configuration

All settings are environment variables prefixed `PHISHSCAN_` (see `.env.example`):

| Variable                          | Default                | Notes |
|-----------------------------------|-------------------------|-------|
| `PHISHSCAN_ENVIRONMENT`           | `development`           | `development` / `test` / `production` |
| `PHISHSCAN_API_HOST`              | `0.0.0.0`                | |
| `PHISHSCAN_API_PORT`              | `8000`                  | |
| `PHISHSCAN_LOG_LEVEL`             | `INFO`                  | |
| `PHISHSCAN_CORS_ORIGINS`          | `http://localhost:3000,http://127.0.0.1:3000` | comma-separated |
| `PHISHSCAN_ENRICHMENT_MODE`       | `mock`                  | `mock` or `real` — see "Enrichment" above |
| `PHISHSCAN_PROVIDER_TIMEOUT_SECONDS` | `5`                   | per DNS query / HTTP request — DNS, RDAP, and the IANA bootstrap fetch only |
| `PHISHSCAN_CT_REQUEST_TIMEOUT_SECONDS` | `3.0`               | per crt.sh HTTP request — see "Certificate transparency latency" above |
| `PHISHSCAN_CT_MAX_ATTEMPTS`       | `2`                     | attempts within the CT time budget below |
| `PHISHSCAN_CT_TIME_BUDGET_SECONDS` | `6.0`                  | hard ceiling on the entire CT lookup |
| `PHISHSCAN_{DNS,RDAP,CT,ASN}_API_KEY` | *(empty)*             | unused — none of the four real providers need a credential |

## Container

See the root [README](../README.md) for Docker/Podman build and run instructions covering both
services together.

## What this build deliberately does not do

- No GraphSAGE, no Transformer, no trained model of any kind. The infrastructure graph is built to
  be a *good input* to GraphSAGE later — deterministic node identity, a snapshot object, a
  documented sparse-context signal — but nothing here trains or runs one.
- No changes to the fusion gate or the phishing classifier beyond what already existed:
  `SemanticDetector`, `GraphDetector`, and `FusionDetector` are still deterministic mocks
  regardless of `PHISHSCAN_ENRICHMENT_MODE` — real enrichment doesn't make the verdict real.
- No webpage crawling, no HTML rendering, no favicon fetching, no browser automation.
- No database. Investigations — and the graph snapshot built for each one — live in memory only and
  don't survive a restart.
- No Redis. Nothing here caches yet, though the provider boundary (`EnrichmentService` →
  `Provider`) is exactly where a cache would sit later, without touching any provider itself.
- No auth, no billing, no PDF export, no background job queue.
- No execution of anything from a submitted URL. The backend never renders, fetches, or follows
  redirects on the target site, and never opens a network connection to a target's resolved
  infrastructure — see "Security" under Enrichment above for what it does instead.

All of the above are deliberate scope boundaries for this stage of the project, not oversights.
