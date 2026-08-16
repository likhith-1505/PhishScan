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

FastAPI · Pydantic v2 · pydantic-settings · uvicorn · httpx · dnspython · pytest · mypy (strict) · ruff ·
torch (CPU) · torch_geometric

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
                        infrastructure/snapshot.py: the GraphSnapshot the GraphSAGE step consumes.
src/ml/graphsage/       inductive GraphSAGE over InfrastructureGraph — feature encoding, the model,
                        training, inference, and serialization. Depends only on domain.infrastructure;
                        never imports providers/, services/enrichment/, or services/investigation/. Not
                        wired into the API yet — see "GraphSAGE" below.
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
tests/                   270 tests: 197 covering URL normalization, canonicalization, graph
                         construction, graph context, graph snapshots, finding generation, fusion
                         weighting, orchestration, the API layer, CT latency/resilience, and every
                         real provider's parsing and error handling against a mocked DNS/HTTP
                         boundary; 73 under tests/ml covering feature encoding, leakage prevention,
                         temporal filtering, sampling, the model, training, inference, and
                         serialization — see "GraphSAGE" below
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

## GraphSAGE

`src/ml/graphsage/` turns one investigation's `InfrastructureGraph` into a fixed-size vector
representation of the target domain, using an inductive GraphSAGE model (Hamilton, Ying & Leskovec,
2017). Read this section's last paragraph first if nothing else: **this milestone does not improve,
or claim to improve, phishing detection.** It implements a representation-learning method correctly
and verifiably. Nothing here is fused with a verdict, trained on a phishing label, or exposed through
the API yet.

**Why GraphSAGE, and why inductive matters.** PhishScan's actual workload is: a domain nobody has
ever investigated arrives, its infrastructure graph gets built for the first time, and *something*
has to produce a representation of it immediately — there is no world where a new investigation
target already has a row in a training-time adjacency matrix. A transductive method (a plain GCN,
or any embedding table keyed by node identity) is the wrong shape for that: its parameters are tied
to a fixed graph seen at training time, and it cannot represent a node it didn't see without being
retrained. GraphSAGE instead learns aggregation *functions* — "combine a node's own features with a
sampled summary of its neighbours' features," applied identically regardless of which node it's run
on — so the exact same trained function runs unmodified on a domain that appeared in training and one
that has never been seen anywhere before. That's not a claimed property here; it's what the cold-start
test below exists to demonstrate mechanically.

**Pipeline.**

```
InfrastructureGraph
  -> GraphFeatureEncoder   (features.py — pure Python, no torch)
  -> GraphSAGEInputBuilder (input_builder.py — first place torch appears)
  -> GraphSAGE             (model.py)
  -> target_domain_embedding
  -> GraphEmbeddingResult  (embedding.py)
```

The product/API graph model (`domain.infrastructure` — `InfrastructureGraph`, `InfrastructureNode`,
`InfrastructureEdge`, all described under "Infrastructure graph" above) never contains a tensor and
never imports `torch`. `GraphFeatureEncoder` is the one place that reads a product graph and produces
plain-Python feature data (`EncodedGraph` — dataclasses, floats, ints, tuples); `GraphSAGEInputBuilder`
is the one place that turns that into `torch` tensors. Nothing downstream of the builder ever looks at
an `InfrastructureNode` again. This split exists so the ML layer can be tested, reasoned about, and
versioned independently of the product graph, and so a change to one never silently breaks the other's
invariants.

**Architectural isolation.** `src/ml/` depends only on `domain.infrastructure`. It never imports
`providers/`, `services/enrichment/`, or `services/investigation/` — it has no idea DNS, RDAP, crt.sh,
or Team Cymru exist, and no idea an HTTP request was ever made. It only ever reads an already-built
`InfrastructureGraph`, the same object `services/graph/builder.py` already produces per investigation.
Nothing in `services/investigation/orchestrator.py` or the API calls into `ml/` yet — that integration
is a future milestone's job, not this one's.

**Library choice.** PyTorch Geometric, chosen over DGL after directly testing both in this project's
actual environment rather than assuming: PyG installs on CPU with zero compiled extensions needed for
a custom `MessagePassing` layer (no `torch-scatter`/`torch-sparse` build step), and a live custom
`MessagePassing` subclass was verified end-to-end before committing to the architecture. One graph
learning library only — no DGL anywhere in this tree.

**Node types.** Exactly the six the infrastructure graph already has — no new node type was added for
this milestone: `domain`, `ip`, `asn`, `registrar`, `nameserver`, `tls_certificate`
(`ml/graphsage/features.py::NODE_TYPE_ORDER`). `html_hash`/`favicon_hash` remain unused, same as in
the product graph itself.

**Edge types.** The same seven the graph builder constructs — `resolves_to`, `announced_by`,
`registered_with`, `delegated_to`, `presents_cert`, `shares_san`, `structurally_identical_to`
(`ml/graphsage/features.py::EDGE_TYPE_ORDER`). Message passing is homogeneous (see below), so edge
type isn't a routing decision, but it is preserved: every message carries a learned embedding of its
edge type, added to the neighbour's features before aggregation (`model.py::TypedSAGEConv.message`).

**Heterogeneous graph handling.** This project chose *homogeneous message passing with explicit
type encodings* over a fully heterogeneous stack (separate weight matrices per relation type,
PyG's `HeteroConv`). Node type is a one-hot block inside every node's dense feature vector; edge type
is injected into message passing via a learned per-edge-type embedding, as above. This was the
simpler, more testable option, and defensible at this graph's scale — 6 node types, 7 edge types, at
most a few dozen nodes per investigation — where a fully heterogeneous architecture (separate encoders
and separate conv weights per relation) would add real implementation and testing surface for a
graph this small without a demonstrated need. See `model.py`'s module docstring for the same
reasoning in code.

**Feature schema.** Every node gets one fixed-width dense vector (27 slots,
`features.py::NODE_DENSE_FEATURE_NAMES`) plus four hashed-categorical bucket indices — fixed width
across every node type, so one shared layer stack can process all of them homogeneously; a slot that
doesn't apply to a given node's type is left at `0.0`, never `NaN`, never omitted.

| Group | Fields | Applies to |
|---|---|---|
| Node type | `node_type_onehot[6]` | all |
| Subject flag | `is_subject` | all |
| Hostname shape | `hostname_length_scaled`, `label_count_scaled`, `subdomain_depth_scaled`, `is_punycode` | domain, nameserver |
| Observation age | `has_first_seen`, `observation_age_days_scaled` | all |
| Domain age | `has_domain_age`, `domain_age_days_scaled` (from RDAP-derived metadata) | domain |
| Graph structure | `resolves_to_out_degree_scaled`, `delegated_to_out_degree_scaled` | domain |
| Graph structure | `resolves_to_in_degree_scaled` | ip |
| IP family | `is_ipv6` | ip |
| Announced prefix | `has_prefix`, `prefix_length_scaled` | asn |
| Certificate validity | `has_cert_validity`, `cert_age_days_scaled`, `cert_validity_duration_days_scaled`, `cert_san_count_scaled` | tls_certificate |
| Certificate trust | `is_self_signed` (a raw, directly observed cryptographic property) | tls_certificate |
| DNS operator | `shares_suffix_with_target` (self-hosted vs. third-party DNS) | nameserver |
| Hashed categoricals | `asn_bucket`, `asn_org_bucket`, `registrar_bucket`, `issuer_bucket` | asn, registrar, tls_certificate |

Unbounded counts/durations go through `log1p` before scaling so a handful of outliers can't dominate.
Hashed categoricals are SHA-256-derived indices (never Python's randomized built-in `hash()`, which
would break reproducibility across process restarts) into 256 buckets by default
(`DEFAULT_HASH_BUCKETS`), looked up against `nn.Embedding` tables the *model* owns — this is the
answer to "never encode a raw AS number, IP address, or certificate ID as a scalar feature": those
identities are hashed into a bounded bucket space and go through a learned embedding, they're never
fed to the network as a number the loss could latch onto directly.

**Leakage prevention.** `GraphFeatureEncoder` never reads `InfrastructureNode.severity`, on any node
type, for any reason — not on the subject node (severity there is set *after* the fusion detector
runs; reading it would mean encoding the very verdict this representation is meant to eventually help
produce) and not on sibling nodes (severity there is a hard-coded heuristic marker from the graph
builder, not an organic infrastructure signal). This is a single, uniform rule with no per-type
carve-out, enforced two ways: `tests/ml/test_leakage_policy.py` asserts two graphs identical except
for node severity encode to byte-identical features, *and* an AST-based structural test walks the
encoder's own source looking for any `.severity` attribute access, so the guard holds even against a
future change that reads severity through an indirect path. Every other field the encoder reads is
either a raw, directly-observed infrastructure fact (hostname shape, IP family, ASN/registrar/issuer
identity, certificate validity dates, SAN count, self-signed-ness) or derived purely from the graph's
own structure (degree counts) — never a phishing label, a suspicious-neighbour count computed from
severity, or any classifier output. No training sample's loss ever reads a label either — see
"Training interface" below.

**Temporal reference time.** `GraphFeatureEncoder.encode_graph(graph, reference_time)` excludes any
node or edge whose `first_seen` is known and falls *after* `reference_time`. A node/edge with
`first_seen is None` is conservatively *included* — an unknown timestamp isn't evidence of a future
observation. `tests/ml/test_temporal_leakage.py` proves this deterministically: a graph with a node
timestamped after `reference_time` produces the identical embedding whether or not that node is
present in the input at all, plus a negative control confirming the test would actually catch a
regression. This is a genuine, documented limitation and not a fully general point-in-time replay
engine: the subject domain node's own `first_seen` is always "when the graph was built," and several
enrichment-derived fields don't carry per-observation timestamps precise enough for exact historical
reconstruction. `reference_time` gives correct behavior for the case the acceptance test targets — an
explicit future node/edge with a known timestamp — not a claim of perfect fidelity for every field.

**Neighbour sampling.** `sampling.py::sample_neighbors` is a bounded, deterministic, per-layer sampler:
for every node acting as a message target, at most `fanout_per_layer[layer]` incoming edges are kept,
sampled uniformly without replacement from a seeded `torch.Generator`; a node with fewer neighbours
than the fanout keeps all of it. It's a simplified single-graph sampler suited to this project's actual
graphs — a few dozen nodes per investigation — not PyG's `NeighborLoader`, which targets planet-scale
graphs with shared adjacency across millions of nodes. Reordering a node's incoming edges never changes
the sampled set's *statistics* and never changes the model's output for a fixed seed — mean aggregation
over the result is order-independent by construction (`tests/ml/test_model.py`'s permutation-invariance
test, and `tests/ml/test_sampling.py`).

**Cold-start behaviour.** `GraphSAGEInferenceService.embed()` never does a training-time lookup of the
target node by ID — every call runs the full encode → build → forward pipeline from scratch against
whatever graph it's given. `tests/ml/test_inference.py` trains on graphs built entirely from domains
`{A, B, C, D}` and then runs inference on domains `{X, Y, Z}` that never appeared anywhere during
training, asserting the pipeline succeeds and produces a correctly-shaped, finite embedding with no
special-casing anywhere in the inference path. This is the actual proof of "inductive," not a claim
about the architecture in the abstract.

**Sparse graph behaviour.** A subject node with zero neighbours, one neighbour, or thirty neighbours
all produce a finite, correctly-shaped embedding with no crash and no `NaN`/`Inf`
(`tests/ml/test_model.py::TestZeroAndSparseNeighbourhoods`,
`tests/ml/test_inference.py`'s sparse-graph cases). Sampling never invents a neighbour that doesn't
exist in the graph — a node with fewer neighbours than the configured fanout simply keeps every real
edge it has (see `sampling.py` above); there is no padding, no synthetic self-loop injection beyond
what `lin_self` already provides architecturally, and no fabricated edge of any kind.

**Model architecture.** `model.py::GraphSAGE` is a stack of `num_layers` (default 2) `TypedSAGEConv`
layers, each doing `relu(lin_self(x) + lin_neighbor(mean_aggregate(messages)))` — mean aggregation is
a valid permutation-invariant *set* aggregator, so the result never depends on the order edges appear
in. `GraphSAGEConfig` (frozen, validated) exposes `num_layers`, `fanout_per_layer` (must have one entry
per layer), `hidden_dimension` (32), `embedding_dimension` (16), `categorical_embedding_dim` (8),
`hash_buckets` (256), and `seed` (1337) — these are reasonable defaults for a correct baseline, not the
product of hyperparameter tuning. The model never seeds any RNG itself; `ml.graphsage.seeding.seed_everything(seed)`
is the caller's job, called before construction wherever reproducibility matters (every test in
`tests/ml/`, `GraphSAGETrainer`, `GraphSAGEInferenceService`'s fallback model).

**Embedding output.** `GraphSAGEInferenceService.embed(graph, reference_time)` returns a
`GraphEmbeddingResult` (frozen Pydantic model): `target_node_id`, `embedding` (a plain `list[float]` of
length `embedding_dimension`), `graph_context_strength` (the same `[0, 1]` signal
`GraphContextCalculator` already computes for the product pipeline — reused, not reinvented, and
computed over the full, non-temporally-filtered graph, a deliberate simplification documented in
`inference.py`), `reference_time`, and a `metadata` dict (node/edge counts, how many were excluded as
future, model config, inference duration — observability only, never parsed downstream). Per the
milestone's explicit naming rule, this is never called or treated as a "confidence," and there is no
phishing-probability field anywhere in this result.

**Training interface.** `training.py::GraphSAGETrainer.train(samples)` trains a fresh model; loading a
dataset (PhishTank, OpenPhish, or anything else) is deliberately not this module's job —
`TrainingSample` is a plain container of `(graph, reference_time, label)` the caller fills in from
wherever it likes. `label` exists purely for interface forward-compatibility with a future supervised
milestone; the loss function never reads it. The actual objective is the unsupervised GraphSAGE
proximity loss from the original paper, adapted to a batch of several small, disjoint
per-investigation graphs rather than one shared graph: for each sample's target embedding, the
positive context is the mean embedding of its directly-connected neighbours in the *same* graph, and
the negative context is another sample's target embedding drawn from the same batch. A sample with
zero neighbours contributes no positive term but is still embedded and still usable as another
sample's negative — handled explicitly, not silently dropped. `TrainingResult.metadata` records
`labels_provided` purely for transparency about what data was *available*, never what was *used*.

**Inference interface.** `inference.py::GraphSAGEInferenceService(config=None, model=None, ...)` —
construct once, call `.embed(graph, reference_time, model=None)` per investigation. If no model is
supplied anywhere (not to the constructor, not to the call), the service constructs a freshly
initialized, deterministically seeded model rather than raising — the embedding produced is
structurally valid but carries no learned signal until a real trained checkpoint is supplied. This is
what keeps the service usable standalone in tests and in any environment that hasn't loaded a trained
model; it is not a claim that an untrained model's output means anything.

**Model serialization.** `model_store.py::GraphSAGEModelStore` writes two files per checkpoint:
`<path>.pt` (just `model.state_dict()` — a plain dict of tensors, nothing else) and `<path>.json`
(format version, the exact `GraphSAGEConfig` needed to reconstruct the architecture, a save timestamp,
and caller-supplied `extra` metadata — training sample count, never labels or raw graph data). Loading
uses `torch.load(..., weights_only=True)`, PyTorch's safe-loading mode that refuses to unpickle
anything beyond tensors and basic containers — a full pickled `nn.Module` is never saved or loaded,
which is the genuinely unsafe pattern (arbitrary code execution on load) this deliberately avoids.
`CHECKPOINT_FORMAT_VERSION` versions the file format itself; `load_model` rejects an unrecognized
version rather than guessing. **No trained checkpoint is committed to this repository** — see
`.gitignore`/`.dockerignore` below. Tests exercise the full save/load round trip against a tiny,
freshly-initialized model written to a temporary directory, never a committed artifact.

**Reproducibility.** `ml.graphsage.seeding.seed_everything(seed)` seeds Python's `random`, NumPy, and
PyTorch's RNGs. It's best-effort, not a guarantee of bit-identical output across different hardware,
PyTorch versions, or CPU thread counts — floating-point reduction order can still vary at that level —
but does guarantee determinism for the same seed on the same machine/environment, which is what every
test in `tests/ml/` relies on. No component seeds itself internally; seeding is always the caller's
explicit choice.

**CPU performance.** Measured on this project's development machine, single-threaded CPU, no GPU:

| | Nodes | Feature encode + tensor build | Inference (encode → embed) |
|---|---|---|---|
| Tiny graph | 2 | ~0.1–0.2ms | ~80ms (includes one-time model construction) |
| Medium/stress graph | 201 | ~2–3ms | ~9ms |

These are measurements printed by `tests/ml/test_performance.py` (`pytest -s`), not asserted
thresholds — CI hardware varies too much for a hard latency budget to mean anything portable. The
tiny-graph number above is dominated by constructing a fresh `GraphSAGE` model (parameter
initialization, embedding table allocation) the first time `GraphSAGEInferenceService` is used without
a supplied model; a service reused across investigations, or one holding a loaded checkpoint, pays
that cost once, not per call — the medium-graph number, measured second, shows the same pipeline at
~9ms once that one-time cost is out of the way.

**CPU requirements and dependencies.** `torch==2.13.0+cpu` and `torch_geometric==2.8.0.post1`, both
CPU-only — `requirements.txt` pins the `+cpu` local-version-suffixed wheel from PyTorch's own CPU index
(`--extra-index-url https://download.pytorch.org/whl/cpu`) specifically so this can never silently
resolve to PyPI's much larger default CUDA build, even with that extra index in play. No CUDA library
is ever pulled in. `torch.cuda.is_available()` is never consulted anywhere in this codebase; every
tensor and every model parameter is CPU by construction, and `tests/ml/test_model.py` asserts exactly
that.

**Container implications.** The Dockerfile itself didn't need to change — `pip install -r
requirements.txt` already honors an embedded `--extra-index-url` line, so the CPU wheels install the
same way inside the image as in a local venv, and no CUDA build is ever pulled in (the point of the
`+cpu` pin). What *does* change honestly: `torch` and `torch_geometric` are large libraries even in
their CPU-only form, and the final image grew from roughly 150-200MB to **~1.15GB**
(`podman images`), almost entirely the single venv-copy layer that now includes them and their own
dependencies (`numpy`, `sympy`, `networkx`). This is a real, meaningful size increase worth knowing
about before deploying this image anywhere size-constrained — it is not something to gloss over as
negligible. Rebuilt and verified end-to-end with Podman: the image builds clean, starts as the
existing non-root `phishscan` user, reaches Podman's `healthy` state on the existing
`/api/v1/health` check, and a synthetic `GraphSAGEInferenceService.embed()` call run *inside* the
running container (Python 3.12, the actual deployment interpreter — see "Reproducibility" above for
why that matters) succeeds and produces a 16-dimensional embedding with zero `torch.jit.script`
deprecation warnings, confirming that warning is specific to this project's Python 3.14 local dev
environment and not a concern in the deployed container.

None of the above is a phishing-detection result. There is no fusion of this embedding with a verdict,
no training against a phishing label, and no benchmark showing it helps classification — that's
explicitly the next milestone's job, not this one's. What exists today is a correctly-implemented,
tested, inductive graph representation-learning pipeline over PhishScan's own infrastructure graph.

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

- No trained-and-deployed model of any kind, and no phishing-relevant Transformer/semantic model yet.
  Inductive GraphSAGE (`src/ml/graphsage/`, see above) exists and is fully tested, but it isn't wired
  into the API, isn't fused with anything, isn't trained on a phishing label, and has no committed
  trained checkpoint — it's a representation-learning pipeline that produces an embedding, not a
  phishing detector.
- No changes to the fusion gate or the phishing classifier beyond what already existed:
  `SemanticDetector`, `GraphDetector`, and `FusionDetector` are still deterministic mocks
  regardless of `PHISHSCAN_ENRICHMENT_MODE` — real enrichment (or a real graph embedding) doesn't
  make the verdict real.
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
