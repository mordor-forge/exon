# exon

`exon` is a single static Go binary that is both a
[Gateway API](https://gateway-api.sigs.k8s.io/) L7 controller and the reverse
proxy it programs. Every governed route runs the **Bio-Proofreading Renewal
Governor** (BPRG, `pkg/bprg`). BPRG is a zero-dependency, allocation-free
estimator that learns a route's latency and error distribution online. It then
decides whether aborting and restarting slow attempts raises clean goodput. If
it does, BPRG chooses the timeout; if it would hurt, BPRG keeps the timer off.

```
client ──> exon data plane ──> Service endpoints / ExternalBackend URLs
             │  (RFC 9728 metadata → AuthPolicy → ModelRouterPolicy →
             │   AIGuardPolicy → credential pool → BPRG)
             │   ▲
             │   └── CompiledRouter (immutable, swapped atomically)
             ▼
        GovernorTable ──> per-rule BPRG ── Observe(outcome, elapsed, t_on, rho)
```

- **Controller** (`exon serve`): watches GatewayClass, Gateway, HTTPRoute,
  Service, EndpointSlice, ReferenceGrant, Secret metadata and the exon CRDs
  `ExonPolicy`, `ExternalBackend`, `AuthPolicy`, `AIGuardPolicy` and
  `ModelRouterPolicy`. It compiles them into an immutable router
  and swaps it in atomically. Every replica serves traffic. Leader election
  gates only `.status` writes.
- **Standalone** (`exon standalone`): the same data plane, configured from a
  YAML file, with no Kubernetes.
- **`exonctl`**: offline golden-vector replay, the simulation benchmark, and
  trace inspection.

Specs live in [`docs/spec/`](docs/spec/). Golden vectors are in
[`testdata/golden_vectors.json`](testdata/golden_vectors.json).

## Contents

- [How the governor works](#how-the-governor-works)
- [Safety guarantees](#safety-guarantees)
- [Install on Kubernetes](#install-on-kubernetes)
- [Quick start](#quick-start)
- [CRD reference](#crd-reference)
- [Standalone mode](#standalone-mode)
- [Observability](#observability)
- [exonctl](#exonctl)
- [Simulation benchmark](#simulation-benchmark)
- [Development](#development)
- [Limitations](#limitations)
- [Repository layout](#repository-layout)

## How the governor works

Each governed rule owns one `bprg.Governor` (≤ 2,560 B of mutable state at 32
bins). For every attempt the proxy feeds:

- the outcome: `ok`, `err`, or `abort` (aborts are right-censored);
- the elapsed time;
- for retries, the rebind overhead `t_on`;
- optionally, cluster utilization `rho` from a Prometheus-compatible query API.

Observations land in a log-spaced, exponentially decayed histogram. Every
`updateEvery` events, `recompute` runs the following:

1. **Kaplan-Meier deconvolution.** Censored aborts become separate
   success-time and error-time densities, giving `mu_hat`, `t_F` (mean
   success latency), `t_S` (mean error latency), and the mixture CV².
2. **Gate 1, accuracy direction.** If errors arrive no later than successes,
   restarting would trade successes for errors. With `t_S ≤ (1+δ_inv)·t_F`,
   `mu_hat > mu_min` and at least 3 error observations, the mode becomes
   `BLOCKED_INVERSION`.
3. **Gate 2, separatrix.** Resets pay only when `CV² > 1 + 2·t_on/t_mix`. A
   Schmitt-trigger band of `δ_sep` separates `SUPERCRIT` from sub-critical
   operation.
4. **Renewal optimization.** BPRG searches the bin edges for the cutoff `τ`
   that maximizes predicted clean goodput `G_ec = (1-mu_ec)/T_ec`. The timer
   it scores is the jittered, exponential-mixture timer it will actually
   sample (the anti-censoring "deep probe").
5. **Load guard.** The predicted effective load `rho·A_work`, which includes
   leaked work from cancelled attempts, is capped at `rho_crit`. Queueing delay
   is modeled as `1/(1-rho_eff)`. When every useful cutoff would overload the
   pool, the mode becomes `BLOCKED_OVERLOAD`.

The resulting modes are `INIT`, `SUPERCRIT`, `SUBCRIT`, `BLOCKED_INVERSION`,
`BLOCKED_OVERLOAD` and `DISABLED_SEPARATRIX`. `SampleTimeout` draws per-attempt
timers lock-free: a randomized timer prevents the censoring bias of a fixed
cutoff. The final allowed attempt always runs unbounded.

Golden parity is the source of truth. `exonctl replay` re-derives 13
checkpoints, a closed-loop deconvolution check and the sampling contract to
within `1e-9`.

## Safety guarantees

- **Non-idempotent requests run exactly once.** `POST`, `PATCH` and other
  unsafe methods are attempted once unless they carry the configured
  `Idempotency-Key` header or are explicitly opted in with
  `allowNonStandardIdempotentMethods`.
- **No retry after commit.** Once response headers are committed downstream,
  exon never retries.
  - `streaming.mode: TTFB` governs time-to-first-byte and never aborts
    mid-stream.
  - `Buffered` holds the response, up to `maxResponseBufferBytes`, so the
    classifier can read it.
- **Request bodies** are replayed from a bounded buffer
  (`maxRetryBodyBytes`). Larger bodies run once.
- **Fail closed.** A policy or ExternalBackend whose Secret is missing is
  marked `Programmed=False`. The last-known-good router keeps serving.
- **Secrets never leak.** Secret values are read through the uncached API
  reader and are never logged, exported, put in status messages or echoed.
  `Authorization` is redacted.
- **Bounded metric labels.** Labels are limited to `namespace`, `route` and
  `rule`, plus fixed enums (`outcome`, `reason`) and an allow-listed
  `tenant` (anything else is reported as `other`).
- **Auth fails closed.** An `AuthPolicy` that does not compile (bad CIDR,
  unreadable CA Secret with no last-known-good bundle, invalid spec) makes
  every rule it covers answer `503`; the route is never served
  unauthenticated. `alg: none`, `HS*`, missing or wrong `aud`, wrong `iss`,
  tokens in query strings or cookies, and identity headers from peers
  outside `trustedProxyCIDRs` are always rejected. An invalid
  `AIGuardPolicy` turns its rules into `503` in the guard (reason
  `policy_error`), leaving any `AuthPolicy` on the same rule intact.
- **Canonical paths only.** Request targets with `.` or `..` segments
  (raw or percent-encoded), empty segments (`//`), encoded slashes or
  backslashes (`%2F`, `%5C`), backslashes or NULs get `400` before route
  matching, so no path can match one rule's policies while the upstream
  resolves it to another.
- **No token or prompt leaks.** JWTs, `Authorization` values, upstream
  secrets and request/response bodies never reach logs, metrics, status or
  error bodies. Config types redact themselves through `slog.LogValuer`.

## Install on Kubernetes

Prerequisites:

- Gateway API v1.7.0 standard CRDs.
- A recent Kubernetes. The end-to-end envtest runs against a 1.37 API
  server.

```sh
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml

# Build and push the multi-arch image (distroless, nonroot, ships only /exon)
docker buildx build --platform linux/amd64,linux/arm64 \
  --build-arg VERSION=v0.1.0 -t <registry>/exon:v0.1.0 --push .

# Install CRDs, RBAC, GatewayClass "exon", Deployment (2 replicas), Service, PDB
(cd config/deploy && kustomize edit set image ghcr.io/mordor-forge/exon=<registry>/exon:v0.1.0)
kubectl apply -k config/deploy
```

`config/deploy` is vendor-neutral. It needs no Prometheus or VictoriaMetrics
operator CRDs: pods carry `prometheus.io/*` annotations, and the optional
scrape objects live in [`examples/observability/`](examples/observability/).

| Component | Location |
|---|---|
| CRDs | `config/crd/bases` (generated by controller-gen) |
| RBAC | `config/rbac`: ClusterRole (read-only watches plus status subresources), namespaced Lease role for leader election |
| Workload | `config/deploy`: PSA `restricted` namespace, read-only root FS, all capabilities dropped, seccomp `RuntimeDefault` |

`exon serve` flags:

| Flag | Default | Meaning |
|---|---|---|
| `--gateway-class` | `exon` | GatewayClass name to reconcile |
| `--controller-name` | `exon.mordor-forge.io/gateway-controller` | `spec.controllerName` to claim |
| `--watch-namespace` | all | restrict watches to one namespace |
| `--http-addr` / `--https-addr` | `:8080` / `:8443` | data-plane listeners (HTTP / TLS-terminating) |
| `--metrics-addr` / `--health-addr` | `:9090` / `:8081` | `/metrics`; `/healthz` and `/readyz` |
| `--leader-elect`, `--leader-election-namespace` | off | gate status writes on a Lease |
| `--status-sync-interval` | `10s` | governor snapshot cadence into `ExonPolicy.status` |
| `--gateway-address` | none | comma-separated addresses to publish in `Gateway.status` |
| `--otlp-endpoint` | env `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP/HTTP metrics and spans |
| `--shutdown-timeout` | `30s` | graceful drain |

## Quick start

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: web, namespace: demo }
spec:
  gatewayClassName: exon
  listeners:
    - { name: http, protocol: HTTP, port: 80, hostname: "api.example.internal" }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: api, namespace: demo }
spec:
  parentRefs: [{ name: web }]
  rules:
    - name: reads
      matches: [{ path: { type: PathPrefix, value: /v1 }, method: GET }]
      backendRefs: [{ name: api, port: 8080 }]
---
apiVersion: exon.mordor-forge.io/v1alpha1
kind: ExonPolicy
metadata: { name: api-reads, namespace: demo }
spec:
  targetRefs:
    - { group: gateway.networking.k8s.io, kind: HTTPRoute, name: api, sectionName: reads }
  debugHeaders: true
  streaming: { mode: TTFB }
  cancellation: { defaultLeakPrior: 0.15, telemetry: { mode: SelfEstimated } }
```

```sh
kubectl get exonpolicies -A   # columns: TARGET MODE TAU MU_HAT CV2 RHO_EFF DAF AGE
# illustrative:
# NAMESPACE NAME       TARGET  MODE       TAU    MU_HAT  CV2   RHO_EFF  DAF   AGE
# demo      api-reads  api     SUPERCRIT  0.083  0.004   7.9   0.12     1.14  5m
```

With `debugHeaders: true`, responses carry `X-Exon-Mode`, `X-Exon-Attempts`,
`X-Exon-Active-Tau-Ms` and `X-Exon-Endpoint-Hash`.

## CRD reference

### `ExonPolicy` (`exon.mordor-forge.io/v1alpha1`, short names `exp` and `exonpol`)

| Field | Purpose |
|---|---|
| `targetRefs[]` | `HTTPRoute` (optionally one rule via `sectionName`), `Service`, or `ExternalBackend`. 1 to 16 entries. |
| `enabled`, `debugHeaders` | master switch; diagnostic response headers |
| `idempotency` | `safeMethods`, `idempotencyKeyHeader`, `allowNonStandardIdempotentMethods`, `maxRetryBodyBytes` |
| `classifier` | `errorStatusCodes`, `grpcErrorCodes`, `retryTransportErrors`, `jsonRPCErrorAsErr` (counts a `{"error": ...}` JSON-RPC envelope as an error; only with `streaming.mode: Buffered`, since the body must be read before the response is committed) |
| `streaming` | `mode: TTFB` or `Buffered`, `maxResponseBufferBytes` |
| `cancellation` | `defaultLeakPrior` (fraction of aborted work that keeps running upstream), `excludePreviousEndpoint`, `telemetry` |
| `cancellation.telemetry` | `mode: SelfEstimated` or `MetricsAPI`. MetricsAPI takes `queryURL`, `query`, `authSecretRef`, `rhoIsEffective` and `pollInterval`, and works with any Prometheus-compatible `/api/v1/query` endpoint. |
| `governor` | `rhoCrit`, `maxAttempts`, `tMin`, `tMax`, `nWarmup`, `updateEvery`, `muMin`, `deltaInv`, `deltaSep`, `deltaSub`, `gammaSuper`, `gammaKeep`, `pFinMin`, `epsilonP`, `epsilonFull`, `jitterLow`, `jitterHigh`, `defaultTOn` |

Operational notes for `MetricsAPI`:

- **Set `rhoIsEffective: true` for live observed backend metrics** (GPU
  KV-cache / active slots, CPU, memory) scraped while exon is governing
  traffic. When `rhoIsEffective` is `false` (default), BPRG treats the scalar
  as the ungoverned baseline load $\rho_0$ and scales it by its cancellation
  speedup — which under prompt cancellation (`defaultLeakPrior` small) can
  predict a much lower effective utilization than what is actually observed.
- **VictoriaMetrics instant-query lag:** VictoriaMetrics applies a default
  `-search.latencyOffset=30s` to `/api/v1/query`. Pass extra query parameters
  on `queryURL` (for example `http://vmsingle.monitoring.svc:8428?latency_offset=1ms&nocache=1`;
  VictoriaMetrics requires `latency_offset >= 1ms`)
  when sub-30s overload reaction is needed; exon preserves both base path
  prefixes (such as `/select/0/prometheus`) and query parameters on `queryURL`.

The API server rejects out-of-range values at admission (OpenAPI bounds plus
CEL rules), using the SPEC §2.2 ranges: `rhoCrit` in (0.06, 0.95], `muMin` in
[0, 1), `pFinMin` and `jitterLow` in (0, 1], `epsilonP + epsilonFull <= 1`,
`jitterHigh >= jitterLow`, `gammaSuper` and `gammaKeep >= 1`, deltas `>= 0`,
`0 < tMin <= tMax` (Go durations such as `500us` or `1m30s`), and byte caps up
to 1 GiB. Unset fields count as their defaults in cross-field rules. Each
`targetRefs[]` group must match its kind (`gateway.networking.k8s.io` for
`HTTPRoute`, empty for `Service`, `exon.mordor-forge.io` for
`ExternalBackend`), and `sectionName` is only valid on `HTTPRoute`.
`MetricsAPI` telemetry needs `queryURL` (http or https) and `query`.

Precedence: `HTTPRoute` with `sectionName` > `HTTPRoute` > `Service` or
`ExternalBackend`. When two policies target exactly the same object, the
oldest wins (ties broken by name) and the other is `Conflicted`.

`status.governors[]` mirrors each governed rule's snapshot: mode, events, τ,
`mu_hat`, `t_F`, `t_S`, CV², `delta_sep`, `rho_est`, predicted `rho_eff`, DAF,
`leak_est` and predicted `G_ec`. Only the leader writes it, every
`--status-sync-interval` or on a mode change.

Conditions:

- `Accepted` and `Programmed`, with reasons `Conflicted`, `Invalid` and
  `TargetNotFound`. A target resolves when the object exists and, for an
  `HTTPRoute` with `sectionName`, the route has a rule of that name.
  `TargetNotFound` means no target resolves; when only some are missing, the
  policy is accepted and the `Accepted` message lists the missing ones.
- `ResolvedRefs`, which is `False` with reason `InvalidSecretRef` when the
  MetricsAPI `authSecretRef` cannot be read. The policy stays programmed,
  and the learned governor is kept:
  - with its last-known-good credentials, if it ever had any;
  - otherwise with `SelfEstimated` telemetry.

`authSecretRef` is read only in `MetricsAPI` mode. An empty selector means no
authentication.

### `AuthPolicy` (short names `authpol` and `eap`)

Makes exon an OAuth 2.1 resource server (or a trusted-header SSO consumer)
for the rules it targets. Pure Go stdlib: JWS RS256/384/512, ES256/384 and
EdDSA, JWK/JWKS, OIDC discovery and RFC 9728 metadata.

| Field | Purpose |
|---|---|
| `targetRefs[]` | `Gateway` or `HTTPRoute` (group `gateway.networking.k8s.io`); `sectionName` only on `HTTPRoute`. 1 to 16 entries. |
| `mode` | `JWT` (default), `TrustedHeaders`, `AnyOf` (either succeeds), `AllOf` (both must) |
| `jwt` | `issuer` (exact `iss`), `jwksURL` (optional; OIDC discovery otherwise), `audiences` (required, 1 to 16), `allowedAlgorithms` (default `RS256`, `ES256`, `EdDSA`), `allowedTypes` (`typ` allow-list, e.g. `at+jwt`), `clockSkew` (default 15s, max 60s), `jwksRefreshInterval` (default 5m, min 30s), `jwksMaxStale` (default 1h, min 1m), `tls` (`caSecretRef`, `serverName`, `insecureSkipVerify`), `protectedResourceMetadata` |
| `jwt.protectedResourceMetadata` | `enabled` (default `true`), `resource` (default first audience), `authorizationServers` (default `[issuer]`), `scopesSupported`, `metadataPath` |
| `trustedHeaders` | `trustedProxyCIDRs` (required; the peer address of the TCP connection must match), `userHeader`, `groupsHeader` |
| `authorization[]` | Rules matched in order; the first match wins. `name` (used as the tenant with `source: RuleName`), `requiredScopes`, `allowedClientIDs`, `allowedSubjects`, `allowedTrustedUsers`, `requiredClaims` (claim → allowed values), `tenant`. With rules present, a caller that matches none gets `403`. |
| `tenant` | `source` (`RuleName` default, `ClientID`, `Subject`, `TrustedUser`, `Claim` + `claimName`), `defaultTenant`, `allowedMetricTenants` (metric label allow-list) |
| `stripHeaders` | Extra request headers to remove. Spoofable identity headers (`X-Forwarded-User`, `X-Auth-Request-*`, `Tailscale-User-*`, …) are always removed. |
| `forwardBearerToken` | Pass the client's `Authorization` upstream (default `false`: stripped) |
| `enforceStreamExpiry` | End the request (including SSE and chunked streams) at `exp + clockSkew` (default `true`) |
| `forwardIdentityHeaders` | `subjectHeader`, `tenantHeader`, `clientIDHeader`: set only from verified identity |

Request flow on a protected rule:

- `GET`/`HEAD` on `/.well-known/oauth-protected-resource<rule path prefix>`
  (a trailing slash is accepted) returns RFC 9728 metadata, unauthenticated
  and never forwarded upstream. When several rules share the path, the
  most specific hostname wins (exact > longest wildcard > any). Any other
  path under that prefix on a protected rule is a local `404`.
  `metadataPath` must start with `/.well-known/`.
- A missing token gets `401` with
  `WWW-Authenticate: Bearer realm="exon", resource_metadata="…"`. An invalid,
  expired or wrong-audience token gets `401 error="invalid_token"`, and a
  valid token without the required scope gets
  `403 error="insufficient_scope"`. Errors are JSON, never redirects.
  `TrustedHeaders`-only rules deny without a `Bearer` challenge.
- Tokens are verified on every request. A token issued for another route's
  audience is not accepted.
- With `enforceStreamExpiry`, a token that expires before the response
  starts gets `401 error="invalid_token"`; one that expires mid-stream
  resets the stream (never a clean end-of-stream), and downstream writes
  get a deadline at the expiry, so a stalled client cannot keep the stream
  or its concurrency slot.
- Verified identity headers are added after hop-by-hop processing, so a
  client cannot remove them by naming them in `Connection`.
- JWKS keys are shared per issuer and cached stale-while-revalidate. An
  unknown `kid` forces at most one refresh per 15 s. Redirects are never
  followed. Past `jwksMaxStale` without a successful fetch the rule answers
  `503` until the IdP is reachable again.

The API server rejects `HS*` and `none` algorithms, a missing `jwt` in `JWT`
mode, a missing `trustedHeaders` in `TrustedHeaders`/`AnyOf`/`AllOf` mode,
an empty `audiences`, an `issuer` with a query or fragment, `clockSkew` above 60s, `source: Claim` without
`claimName`, a non-Gateway-API group, and `sectionName` on a `Gateway`.

Precedence: `HTTPRoute` with `sectionName` > `HTTPRoute` > `Gateway`.
Conflicts resolve as for `ExonPolicy`. Conditions: `Accepted`, `Programmed`
(`False`/`Invalid` when rules fail closed with `503`) and `ResolvedRefs`
(`False`/`InvalidSecretRef` when `tls.caSecretRef` cannot be read; the last
known good CA bundle keeps serving).

### `AIGuardPolicy` (short names `aigpol` and `aig`)

Admission control for AI backends, enforced after authentication and
before the BPRG attempt loop.

| Field | Purpose |
|---|---|
| `targetRefs[]` | `HTTPRoute` (optionally `sectionName`), `Service` or `ExternalBackend`, same rules as `ExonPolicy` |
| `maxRequestBodyBytes` | Hard body cap (`413`), including chunked bodies. Default 1 MiB when `llm` is set. |
| `concurrency` | `maxInFlight` (1 to 100000), `maxQueueDepth` (FIFO, default 0), `queueTimeout` (default 10s), `retryAfterSeconds` (default 5). A full queue or a timeout gets `429` with `Retry-After`; `queueTimeout` is one budget across the tenant and route queues and must be > 0. A client that leaves while queued is an abort, not a `429`. Slots are released on completion, client disconnect or panic. Limiters survive reloads, and changed limits are applied in place. |
| `llm` | OpenAI / Anthropic JSON inspection on `POST`, `PUT` and `PATCH`: `allowedModels` (exact or `prefix*`), `maxOutputTokens` (`max_tokens`, `max_completion_tokens`, `max_output_tokens`), `maxReasoningEffort` (`minimal` … `max`; `reasoning_effort`, `reasoning.effort`, `output_config.effort`), `action` (`Reject` → `403`, `Clamp` → rewrite), `requireModel`. Clamping splices the original bytes, updates `Content-Length` and feeds the BPRG replay buffer. Malformed JSON, duplicate keys and token limits that are not non-negative integers get `400`. In `tenants[].llm`, an explicit `allowedModels: []` clears the base allow-list; leaving it out inherits it. |
| `onDemand` | `enabled`, `retryAfterSeconds` (default 30), `message`. A refused connection (`ECONNREFUSED`, not a timeout or DNS failure) or a pool with no endpoints gets `503` with `Retry-After` after one attempt, with no failover or retry storm and no governor sample. |
| `tenants[]` | Per-tenant overrides keyed by the `AuthPolicy` tenant: `maxInFlight` (share of the target's slots, `429 tenant_limit`), `maxRequestBodyBytes`, `llm` |

Precedence: `HTTPRoute` with `sectionName` > `HTTPRoute` > `Service` or
`ExternalBackend`. Conditions: `Accepted` and `Programmed`.

### `ExternalBackend` (short name `extb`)

An out-of-cluster upstream usable as an HTTPRoute `backendRef`
(`group: exon.mordor-forge.io`, `kind: ExternalBackend`).

- `endpoints[]`: `url` (`http(s)://host[:port]`) and `weight`.
- `tls`: `caSecretRef` (`name` required, `key` defaults to `ca.crt`),
  `serverName`, `insecureSkipVerify`.
- `authHeaders[]`: header, prefix and `secretKeyRef` (`name` and `key` both
  required), injected upstream and never logged. Pair with a Gateway API
  `RequestHeaderModifier` filter removing downstream `Authorization` /
  proxy-identity headers when enforcing zero downstream-token passthrough.
- `transport`: `enableH2C`, `maxIdleConnsPerHost`, `dialTimeout`.

When fronting Host/SNI-strict reverse proxies (such as Tailscale Serve, Envoy
or Caddy), set both `ExternalBackend.spec.tls.serverName` and a Gateway API
`URLRewrite` `hostname` filter on the `HTTPRoute` rule so the upstream HTTP
`Host` header matches TLS SNI.

When a referenced Secret disappears, exon keeps serving the last-known-good
pool.

#### `credentialPool` (multi-key BYOK and OAuth credentials)

`spec.credentialPool` replaces `authHeaders` with an ordered pool of up to
32 credential slots. Each request leases one slot; its headers are applied
last, so the slot always wins over route filters and `authHeaders`.

| Field | Purpose |
|---|---|
| `slots[].name` | Unique, `^[a-zA-Z0-9._-]{1,64}$`; used in metrics, status and `X-Exon-Credential-Slot` |
| `slots[].type` | `StaticHeader`, `OAuth2Refresh`, `OAuth2ClientCredentials` or `SecretToken`; exactly the matching block must be set |
| `slots[].tenants` | Pins the slot to `AuthPolicy` tenants. Pinned slots are tried first, then shared ones (unless `disableSharedFallback`). |
| `slots[].cooldownOnStatus` | Statuses that put the slot on cooldown (default `429`) |
| `slots[].tier`, `disabled`, `extraHeaders`, `extraSecretHeaders` | Informational tier, kill switch, static and Secret-backed extra headers |
| `slots[].preset`, `jwtHeaders`, `usageURL` | Optional `OpenAICodex` preset (defaults token URL, public client ID, `PublicClient`, 2m skew, WHAM usage URL, derived `ChatGPT-Account-ID` / residency JWT headers, and `originator`/`User-Agent` defaults), custom unverified JWT claim-to-header extractors, and optional live subscription quota endpoint URL |
| `maxFailoverAttempts` | Pre-commit retries on the next slot after a cooldown status (0 to 4, default 2) |
| `maxFailoverBodyBytes` | Request body buffered so a failover can replay it (default 1 MiB, max 16 MiB) |
| `defaultCooldown` / `maxCooldown` | Cooldown when `Retry-After` is absent (default 60s), and its upper clamp (default 15m) |

- **Cooldowns** honour `Retry-After` (seconds or HTTP date), clamped to
  `[1s, maxCooldown]`. Slot state is keyed by backend, slot and credential
  fingerprint, so it survives reloads but resets when the key changes.
  A credential failover is never fed to BPRG.
- **Exhaustion:** every eligible slot cooling down gets `429
  credentials_exhausted` with `Retry-After`; no usable slot at all gets
  `503 credentials_unavailable`. A request that the upstream already turned
  away gets the upstream's own response instead when no other credential can
  take over (the next slot gets no token, or a refused token is not renewed),
  unless another model target is left.
- **`OAuth2Refresh` / `OAuth2ClientCredentials`** refresh access tokens in
  memory with single-flight, a `refreshSkew` margin, no redirects, a 64 KiB
  response cap and a redacted token URL. A rotated refresh token is kept in
  memory only: exon never writes Secrets. On an upstream `401` with a
  replayable request body, exon invalidates the cached token, refreshes via
  single-flight, and retries once transparently on the same slot.
- **Subscription quota visibility:** upstream `x-codex-*` rate-limit headers
  are captured passively on every leased response (dropping zero-minute
  placeholder windows on weekly-only plans), exported as bounded Prometheus
  gauges (`exon_subscription_quota_*`), emitted as normalized `X-Exon-Quota-*`
  response headers when `emitRoutingHeaders` is enabled, and served through
  the optional authenticated `ModelRouterPolicy.spec.quotaEndpoint`
  (`GET /v1/quota`, supporting `?live=false`, `?refresh=true`, and
  `?provider=<name>`).
- **`SecretToken`** reads an access token (and optional expiry) that an
  external syncer rotates in a Secret; changes hot-reload through the
  Secret watch.
- A missing Secret only invalidates its own slot (`ResolvedRefs=False`
  names it); a pool with no usable slot fails closed with `503`.

Every token type redacts itself in logs (`slog.LogValuer`, `fmt.Stringer`,
`fmt.GoStringer` all return `[REDACTED]`).

### `ModelRouterPolicy` (short names `mrpol` and `mr`)

Routes OpenAI- and Anthropic-style requests by their JSON `model` to
provider targets, with failover and optional schema translation. It
attaches to an `HTTPRoute` (optionally a `sectionName`); the attached rule
needs no `backendRefs`.

| Field | Purpose |
|---|---|
| `targetRefs[]` | `HTTPRoute`, optional `sectionName` (rule beats route; oldest policy wins a tie, the other gets `Accepted=False, Conflicted`) |
| `routes[]` | `name`, `match` (`model` exact or `prefix*`, or `default: true`; optional `tenants` and `paths`), `advertisedModels`, `targets[]` (1 to 8) |
| `targets[]` | `provider`, `backendRef` (`Service` with `port`, or `ExternalBackend`; cross-namespace needs a `ReferenceGrant`), `protocol`, `rewriteModel`, `pathOverride`, `hostOverride`, `defaultMaxTokens`, `extraHeaders` |
| `protocol` | `Passthrough` (default), `OpenAIChatToAnthropic`, `AnthropicToOpenAIChat`, `OpenAIChatToGemini`, `OpenAIEmbeddingsToGemini`, `OpenAIChatToOpenAIResponses` |
| `modelsEndpoint` | `GET /v1/models` catalog (path configurable), filtered by the `AIGuardPolicy` allow-list |
| `quotaEndpoint` | Optional authenticated `GET /v1/quota` subscription quota status endpoint (disabled by default; path configurable) |
| `maxInspectBodyBytes` | Body inspected for `model` (default 1 MiB, `413` above) |
| `maxTargetFailovers`, `failoverOnStatus` | Pre-commit failover to the next target (default 2 failovers on `429`, `502`, `503`, `504`) |
| `emitRoutingHeaders` | `X-Exon-Provider`, `X-Exon-Model`, `X-Exon-Credential-Slot`, cache-token headers, and normalized `X-Exon-Quota-*` headers (default on) |
| `passThroughUnmatchedPaths` | Let non-write requests that are not the catalog reach the rule's static backends |

Request order: `AuthPolicy` → model resolution (exact > longest prefix >
`default`) → `AIGuardPolicy` on the public model (clamping happens before
translation) → target and credential selection → BPRG. Failover happens
only before response headers are sent downstream, on a listed status, a
dial error, a cold or empty backend, or an unavailable credential pool.

- **Passthrough** streams the upstream bytes untouched and taps usage from
  JSON bodies and the final SSE events.
- **Translated** routes send `Accept-Encoding: identity`, flush each SSE
  frame as it is translated, map cache hits to the canonical usage fields
  and attach the provider's original usage as `usage.x_exon_provider_usage`.
  A rewritten model is validated before it enters a Gemini path (no `/`,
  `..`, `?` or `#`).
- Errors use the OpenAI error envelope: `400 invalid_json`,
  `model_required`, `404 model_not_found`, `413`, `502 translate_error`,
  `503 policy_error` (an invalid policy fails closed on its targets).

Conditions: `Accepted`, `ResolvedRefs`, `Programmed`. See
[`examples/multi-provider-byok/`](examples/multi-provider-byok/).

## Standalone mode

```sh
go run ./cmd/exon standalone --config examples/standalone-local/routes.yaml
```

The YAML schema mirrors the IR: `listen`, `routes[].rules[]` with matches and
`policy`, `backends[]`, and `policies[]` that use the same fields as
`ExonPolicy.spec`. `authPolicies[]` and `aiGuardPolicies[]` (`name` +
`spec`, same fields as the CRDs) attach by name through `authPolicy` /
`aiGuardPolicy` on a route or rule; the rule-level value wins. A route or
rule `modelRouter` takes the `ModelRouterPolicy` spec inline (backend refs
name standalone `backends[]`), and `backends[].credentialPool` takes the
`credentialPool` spec, with Secret refs resolved to files relative to the
config file. Unresolvable slots fail the load in standalone mode. In
standalone mode a private IdP CA comes from `authPolicies[].jwksCAFile`
instead of `jwt.tls.caSecretRef`. The file reloads on `SIGHUP` and on content change (polled
every `--reload-interval`). See
[`examples/standalone-local/`](examples/standalone-local/).

## Observability

| Kind | Details |
|---|---|
| Prometheus metrics (`:9090/metrics`) | Gateway counters: `exon_gateway_requests_total`, `exon_gateway_attempts_total`, `exon_gateway_unmatched_requests_total`, `exon_router_reloads_total`; histogram `exon_gateway_request_duration_seconds`. Per-rule governor gauges: `exon_governor_mode`, `exon_governor_active_tau_seconds`, `exon_governor_timer_active`, `exon_governor_mu_hat`, `exon_governor_t_f_hat_seconds`, `exon_governor_t_s_hat_seconds`, `exon_governor_cv_mix2_hat`, `exon_governor_delta_sep`, `exon_governor_rho_est`, `exon_governor_leak_est`, `exon_governor_pred_rho_eff`, `exon_governor_pred_a_work`, `exon_governor_pred_goodput_per_second`, `exon_governor_events`. Guards: `exon_auth_decisions_total{namespace,route,rule,outcome,reason}`, `exon_jwks_refresh_total{issuer,outcome}`, `exon_aiguard_decisions_total{namespace,route,rule,tenant,outcome,reason}`, gauges `exon_aiguard_inflight` and `exon_aiguard_queue_depth`. Guard denials count as `outcome="denied"` in `exon_gateway_requests_total`. Each request records at most one auth and one guard decision (a later `413`, cold-backend `503` or expiry replaces the admission verdict). The guard `reason` enum adds `policy_error` (invalid `AIGuardPolicy`). The `issuer` label never carries userinfo, query or fragment. Credentials and models: `exon_credential_selections_total{backend,slot,outcome}`, `exon_credential_cooldowns_total{backend,slot,status}`, gauge `exon_credential_cooldown_active{backend,slot}`, `exon_oauth_refresh_total{backend,slot,outcome}`, subscription quota gauges `exon_subscription_quota_used_ratio{backend,slot,window}`, `exon_subscription_quota_window_seconds{backend,slot,window}`, `exon_subscription_quota_reset_timestamp_seconds{backend,slot,window}`, `exon_model_route_decisions_total{namespace,route,rule,tenant,provider,model,outcome}` and `exon_ai_tokens_total{namespace,route,rule,tenant,provider,model,kind}`. `backend`, `slot`, `provider` and `model` only ever carry configured names (the `model` label is the route name) or `other`/`none`, never a client-supplied string; series of removed backends and routes are dropped on reload. |
| OTLP/HTTP | Metrics and spans, enabled with `--otlp-endpoint` or `OTEL_EXPORTER_OTLP_ENDPOINT` |
| [`examples/observability/`](examples/observability/) | `VMServiceScrape`, `ServiceMonitor`, an OTLP env patch, and `alerts.yaml` (sustained `BLOCKED_OVERLOAD` or `BLOCKED_INVERSION`, predicted utilization near `rho_crit`, high abort rate, unavailable requests, router reload failures) |

## exonctl

```sh
exonctl replay  --input testdata/golden_vectors.json --tol 1e-9   # exit 0 = parity
exonctl bench   --seeds 24 --adversarial [--adv-seeds 12] [--regimes R1,Adv3] [--format md|json] [--output f]
exonctl inspect --input trace.json [--at-event N] [--bins] [--format text|json]
```

`inspect` accepts either a golden-format object (`config` plus `trace`) or a
bare JSON array of `{"outcome": "ok|err|abort", "duration_s": ...}` events.
It prints:

- the snapshot;
- a gate-by-gate explanation of the mode;
- the Kaplan-Meier completion curve over the histogram bins (aborts
  censored).

Exit codes: `0` pass, `1` check or gate failure, `2` usage error.

## Simulation benchmark

`make simbench` runs `exonctl bench --seeds 24 --adversarial`: the 11
regimes at 24 seeds and the 7 adversarial workloads at
12 seeds (`--adv-seeds`, default `--seeds/2`), 12
policies each. It is deterministic and takes a few seconds.

**It currently exits 1.** Under the canonical definitions 15 of
18 workloads pass every gate; Adv1_PureExp, Adv2_NearSeparatrix, Adv4_ExtremeLeakCliff fail (see
[Failing gates](#failing-gates)). The workloads and baselines are fixed by
the spec (`docs/spec/ACCEPTANCE_TESTS.md`, Tier 5) and were not tuned to
pass. One gate was changed by the spec owner: R10's absolute floor
`G_ec >= 1.70` became `G_ec >= 0.95x NoReset`, because NoReset itself sits
at 1.674, which made the absolute floor depend on the
seed set.

Every number in this section is generated from
`exonctl bench --seeds 24 --adversarial --format json`.

### Method

The authoritative definitions are in Tier 5 of
[`docs/spec/ACCEPTANCE_TESTS.md`](docs/spec/ACCEPTANCE_TESTS.md), together
with the regime parameter table and every interpretation choice. In short:

- **Simulator** (`internal/sim`): a paired common-random-numbers
  M/G/1×K discrete-event simulator.
  - K = 8 FCFS replicas, `BASE_SEED = 20260601`, `max_attempts = 16`.
  - Each phase issues exactly N Poisson requests at
    `λ = ρ0·K / ⟨T_mix⟩`. No warmup is discarded.
  - Attempt `i` of request `r` draws replica, rebind jitter, error coin and
    service demand from its own CRN stream, so every policy sees the same
    arrivals and first attempts within a (regime, seed) pair.
- **Client view.** Replicas are picked uniformly per attempt. Every
  attempt draws `t_on = T_on·U[0.8, 1.2]` and reports it to the policy;
  only retries are delayed by it (first try free). The timer includes
  queueing. Errors are terminal; only timer aborts restart.
- **Leaky cancellation.** An aborted in-service attempt keeps running for
  `γ·remaining`. An aborted queued attempt leaves a ghost job of
  `γ·work`.
- **R8** adds pool-wide brownouts: Poisson windows of 450 ms at 0.08/s.
  An attempt dispatched inside one fails late. **R7** has per-replica
  error rates.
- **Telemetry.** `observed` passes, before every observation,
  `rho = min(0.95, Σ busy_added / (K·max(Δt, 1e-4)))` over the last 100
  events (completions add their work; aborts add the work they hold their
  replica for, including leak) with `RhoIsEffective`, plus the regime's
  `gamma_leak`. R10 passes nothing and the governor self-estimates.
- **Metrics.**
  - `G_ec` = successful requests / Σ end-to-end latency.
  - `mu_ec` counts errors plus requests unfinished at the hard stop.
  - `rho_eff` = busy time including ghost work / (K × last arrival).
  - Per regime, the paired per-seed `G_ec` difference against every
    policy, with a 95% t interval, t-test and Wilcoxon p-values and seeds
    won.
- **Baselines** (shared cadence: warm after 50 completions, refresh every
  16 observations, aborts censored in a Kaplan-Meier window):
  - `TailQuantileTB_p95` / `_p90`: KM quantile over 200 attempts plus a
    token bucket (cap 10, +0.1 per completion, −1 per abort).
  - `LubyRestart`: Luby sequence with unit = KM median.
  - `LatOnlyEmpirical`: the BPRG engine with Gate 1, the load guard and
    hysteresis disabled; errors count as completions.
  - `LoadAwareHedge`: KM p90 restart over 250 attempts while `rho < 0.70`,
    with 5% shadow probes.
  - `AdaptiveOutlierBreaker`: no timer; Gradient2 plus Envoy-style
    outlier ejection.
- **Causal ablations:** `NoGate1`, `NoOverheadTerm`, `PureExp` (unjittered
  exponential timer model) and `NoLoadGuard`.

**Simulator versus data plane.** The simulator reports `t_on` on first
attempts too. The proxy can only measure it across a re-dispatch, so a
deployed governor uses `governor.defaultTOn` (2 ms by default) until its
first abort. Set `defaultTOn` to the backend's known rebind cost to match
the benchmark's assumption.

### Results

"Best baseline" is the highest mean `G_ec` among the six tuned baselines
(NoReset and the ablations excluded).

| Regime | seeds | exon-BPRG G_ec | mu_ec | rho_eff | abort rate | NoReset G_ec (mu_ec) | best baseline G_ec (mu_ec) | paired diff vs it [95% CI] | modal mode | gates |
|---|---:|---:|---:|---:|---:|---|---|---|---|---|
| R1_HeavyTail_GreyFailure | 24 | 23.87 | 0.0207 | 0.093 | 0.328 | 2.69 (0.2003) | LatOnlyEmpirical 23.88 (0.0239) | -0.01 [-0.43, +0.41] | SUPERCRIT | 3/3 |
| R2_FastFail_ErrorInversion | 24 | 7.96 | 0.3196 | 0.253 | 0.000 | 7.96 (0.3196) | LoadAwareHedge 8.47 (0.3501) | -0.51 [-0.60, -0.43] | BLOCKED_INVERSION | 2/2 |
| R3_LightTail_HighOverhead | 24 | 23.41 | 0.0992 | 0.252 | 0.004 | 23.43 (0.1018) | TailQuantileTB_p95 23.50 (0.0682) | -0.10 [-0.30, +0.11] | DISABLED_SEPARATRIX | 2/2 |
| R4_NonStationary_MultiPhase | 24 | 15.68 | 0.1244 | 0.188 | 0.224 | 2.40 (0.2062) | LatOnlyEmpirical 15.98 (0.2401) | -0.30 [-0.61, +0.02] | SUPERCRIT | 2/2 |
| R5_LeakyHighLoad_QueueStress | 24 | 1.53 | 0.1550 | 0.743 | 0.106 | 1.67 (0.1613) | TailQuantileTB_p95 1.81 (0.1542) | -0.28 [-0.42, -0.15] | BLOCKED_OVERLOAD | 3/3 |
| R6_HighLoad_PromptCancel | 24 | 18.39 | 0.0204 | 0.275 | 0.388 | 0.57 (0.2003) | LubyRestart 19.75 (0.0157) | -1.36 [-2.13, -0.58] | SUPERCRIT | 5/5 |
| R7_Boundary_StickyReplica | 24 | 27.03 | 0.1221 | 0.221 | 0.179 | 15.51 (0.2190) | AdaptiveOutlierBreaker 33.96 (0.0437) | -6.93 [-7.95, -5.90] | SUPERCRIT | 2/2 |
| R8_Boundary_CorrelatedOutage | 24 | 8.25 | 0.1783 | 0.404 | 0.134 | 8.33 (0.2083) | LatOnlyEmpirical 8.59 (0.1712) | -0.34 [-0.67, -0.02] | SUPERCRIT | 2/2 |
| R9_Trimodal_DelayedInversion | 24 | 9.02 | 0.1991 | 0.161 | 0.129 | 3.46 (0.2498) | LatOnlyEmpirical 7.46 (0.4406) | +1.57 [+1.42, +1.72] | SUPERCRIT | 4/4 |
| R10_NoTelemetry_SelfEst | 24 | 1.67 | 0.1605 | 0.703 | 0.010 | 1.67 (0.1613) | TailQuantileTB_p95 1.81 (0.1542) | -0.14 [-0.23, -0.06] | BLOCKED_OVERLOAD | 4/4 |
| R11_NearSeparatrix_OverheadBarrier | 24 | 22.39 | 0.1013 | 0.250 | 0.052 | 22.32 (0.1018) | LoadAwareHedge 22.92 (0.1014) | -0.53 [-0.75, -0.32] | BLOCKED_INVERSION | 2/2 |
| Adv1_PureExp | 12 | 22.19 | 0.1003 | 0.254 | 0.049 | 22.22 (0.1012) | TailQuantileTB_p90 22.77 (0.1002) | -0.58 [-0.90, -0.25] | BLOCKED_INVERSION | **0/1 FAIL** |
| Adv2_NearSeparatrix | 12 | 22.22 | 0.1001 | 0.252 | 0.054 | 22.12 (0.1012) | LoadAwareHedge 22.83 (0.1008) | -0.61 [-0.84, -0.38] | BLOCKED_INVERSION | **0/1 FAIL** |
| Adv3_JitterBracketSpike | 12 | 27.69 | 0.0796 | 0.112 | 0.444 | 5.33 (0.2468) | LubyRestart 34.76 (0.0719) | -7.07 [-8.32, -5.82] | SUPERCRIT | 2/2 |
| Adv4_ExtremeLeakCliff | 12 | 1.08 | 0.1974 | 0.749 | 0.018 | 1.14 (0.1981) | LoadAwareHedge 1.01 (0.1927) | +0.06 [+0.02, +0.11] | BLOCKED_OVERLOAD | **1/2 FAIL** |
| Adv5_SubcritFirstOrder | 12 | 12.39 | 0.1472 | 0.166 | 0.641 | 2.83 (0.6468) | LatOnlyEmpirical 12.80 (0.1395) | -0.41 [-1.16, +0.34] | SUBCRIT | 3/3 |
| Adv6_EfronLongRun | 12 | 53.08 | 0.0298 | 0.059 | 0.245 | 2.05 (0.2011) | LatOnlyEmpirical 56.05 (0.0291) | -2.97 [-4.78, -1.16] | SUPERCRIT | 3/3 |
| Adv7_RapidFlip200 | 12 | 10.06 | 0.2079 | 0.151 | 0.297 | 4.50 (0.2212) | LatOnlyEmpirical 13.98 (0.2709) | -3.92 [-5.25, -2.59] | BLOCKED_INVERSION | 2/2 |

Robustness across all 18 workloads:

| Policy | geo-mean G_ec / NoReset | worst G_ec / NoReset (regime) | regimes < 0.97x NoReset | worst mu_ec - mu_NoReset (regime) | max rho_eff |
|---|---:|---|---:|---|---:|
| **exon-BPRG** | **2.44x** | 0.914x (R5) | 2 | +0.0000 | 0.749 |
| NoReset | 1.00x | 1.000x | 0 | +0.0000 | 0.735 |
| TailQuantileTB_p95 | 1.19x | 0.844x (Adv4) | 2 | +0.0148 (R2) | 0.770 |
| TailQuantileTB_p90 | 1.33x | 0.811x (Adv4) | 2 | +0.0286 (R2) | 0.780 |
| LubyRestart | 1.52x | 0.047x (Adv4) | 6 | +0.2344 (R2) | 0.975 |
| LatOnlyEmpirical | 2.06x | 0.361x (Adv4) | 4 | +0.4713 (R2) | 0.905 |
| LoadAwareHedge | 1.38x | 0.890x (Adv4) | 2 | +0.0304 (R2) | 0.763 |
| AdaptiveOutlierBreaker | 0.94x | 0.756x (Adv4) | 12 | +0.0000 | 0.726 |
| Abl-NoGate1 | 2.54x | 0.888x (R5) | 2 | +0.0505 (R2) | 0.752 |
| Abl-NoOverheadTerm | 2.44x | 0.918x (R5) | 2 | +0.0000 | 0.749 |
| Abl-PureExp | 2.00x | 0.987x (Adv4) | 0 | +0.0000 | 0.740 |
| Abl-NoLoadGuard | 2.15x | 0.378x (Adv4) | 3 | +0.0000 | 0.894 |

### Failing gates

| Regime | Gate | Observed |
|---|---|---|
| Adv1_PureExp | `abort rate <= 0.02` | 0.0494 |
| Adv2_NearSeparatrix | `abort rate <= 0.03` | 0.0540 |
| Adv4_ExtremeLeakCliff | `G_ec >= 0.95x NoReset` | exon-BPRG 1.0753 vs NoReset 1.1380 |

Each failure was traced per observation through the governor snapshot. All
three are governor warmup behavior, not simulator bugs. Reporting the real
`t_on` from the first attempt and counting aborted work in the utilization
window (both canonical) did not change the verdicts: Adv1 abort rate moved
from 0.0506 to 0.0494, Adv2 from 0.0647 to
0.0540, Adv4 from 0.911× to 0.945× NoReset.

- **Adv1 (abort ≤ 0.02) and Adv2 (abort ≤ 0.03).** `G_ec` is unaffected
  (0.998× and 1.004× NoReset); the aborts are
  wasted attempts. The governor's first recompute happens after 64
  observations, about 1 s in. In the Adv1 seed-1 trace that estimate reads
  CV² = 1.651 for an exponential workload whose true CV² is 1, even though
  `t_on` is already correct (4.9 ms). The governor goes SUPERCRIT and its
  own censored aborts keep the estimate above the separatrix until about
  event 600. All of that seed's 297 aborts happen in the first 5 s; after
  that it never resets again. `Abl-PureExp`, without jitter or deep-probe
  correction, aborts only 0.0173 and
  0.0114. The cause is the
  small-sample CV² estimate at the end of warmup together with the probe
  sampler.
- **Adv4 (`G_ec ≥ 0.95× NoReset`).** exon-BPRG reaches 0.945×.
  At the first recompute (64 events, about 1.2 s) the pool is still
  filling from empty, so even the event-based window reads `rho` ≈
  0.30–0.43 against a target of 0.76. The governor goes SUPERCRIT and
  aborts 40–54 attempts at `γ = 0.95` before the load guard trips
  (`BLOCKED_OVERLOAD`) for the rest of the run. The leaked work leaves a
  backlog that a 0.76-loaded FCFS pool drains slowly. Every reset baseline
  also loses to NoReset here; the best, LoadAwareHedge, reaches
  1.013 against 1.138.

### Reading the results honestly

- **exon-BPRG is the per-workload `G_ec` winner in only 2 of
  18 workloads.** `LatOnlyEmpirical` is the strongest single
  baseline on grey-failure workloads, and `LubyRestart` wins R6 and Adv3.
  In R7, as the spec expects, `AdaptiveOutlierBreaker` wins by routing
  around the sticky replicas (33.960 vs
  27.035).
- **Its value is robustness.**
  - It never raises `mu_ec` above NoReset.
  - Its geometric-mean gain over NoReset is 2.44×.
  - Its worst case is 0.914× in R5.
  - The aggressive baselines buy their wins with error inflation or a
    collapse under leaky load. `LatOnlyEmpirical` adds
    +0.4713 to `mu_ec` in
    R2 and falls to
    0.361× in Adv4.
    `LubyRestart` falls to 0.047× in
    Adv4.
- **Where exon-BPRG loses to NoReset:** R5 (0.914×, within its
  gate) and Adv4 (0.945×, failing). In both, resets placed
  before the load guard engages add leaked work at high load. In R5 the
  observed `rho` starts low, so it resets more than the self-estimating
  R10 variant (0.998×).
- **Ablations:**
  - `PureExp` has the best worst case (0.987×) and
    fewer aborts in Adv1/Adv2, but it gives up part of the gain (geo-mean
    2.00×) and collapses in Adv5
    (2.937 vs 12.387).
  - `NoLoadGuard` falls to 0.378× in
    Adv4.
  - `NoGate1` has a slightly higher geo-mean
    (2.54×) but adds
    +0.0505 to `mu_ec` in
    R2. Gate 1 trades goodput for accuracy by
    design.
  - `NoOverheadTerm` is indistinguishable from the full governor at these
    overheads (geo-mean 2.44×).

## Development

```sh
make test          # unit tests
make race          # go test -race ./...
make vet lint      # go vet + golangci-lint
make replay        # golden parity (tol 1e-9)
make bench         # pkg/bprg microbenchmarks (0 allocs/op on hot paths)
make simbench      # full SOTA simulation gate
make envtest       # real kube-apiserver + etcd end-to-end (downloads assets)
make generate manifests   # after editing api/v1alpha1
make cross         # CGO_ENABLED=0 linux/amd64 + linux/arm64
```

Microbenchmarks (Ryzen 9 3900X):

| Benchmark | Time | Allocs |
|---|---|---|
| `Governor.Observe` | 31 ns/op | 0 |
| `recompute` | 1.65 µs/op | 0 |
| `SampleTimeout` | 17 ns/op (1.2 ns/op parallel) | 0 |
| `CompiledRouter.Match` | 55 ns/op | 0 |

`make envtest` points `KUBECONFIG` at `/dev/null`. The test starts its own
API server and never touches your current kube context. When running
`exon serve` locally, use a throwaway kubeconfig too.

## Limitations

- **Gateway API coverage:**
  - Supported: `HTTPRoute` only, with exact and prefix path matches, exact
    header matches and method matches; `RequestHeaderModifier`,
    `ResponseHeaderModifier` and `URLRewrite` filters; weighted Service and
    ExternalBackend refs; HTTP and HTTPS (TLS terminate) listeners;
    `ReferenceGrant`.
  - Rejected with `Accepted=False, UnsupportedValue`: regex path and header
    matches, query-param matches, other filters (`RequestRedirect`,
    `RequestMirror`, `ExtensionRef`), per-backend filters, and a `URLRewrite`
    `ReplacePrefixMatch` in a rule with a non-`PathPrefix` match.
  - Listener `attachedRoutes` counts only routes with `Accepted=True`.
  - GRPCRoute, TLSRoute and TCPRoute are not watched.
  - Listener ports are informational. Traffic is served on the
    `--http-addr` / `--https-addr` sockets. A route attached to several
    listeners of the same protocol matches the union of their hostnames.
    Hostnames are never mixed across protocols, so an HTTPS-only hostname
    is not served over plaintext HTTP.
- Requests apportioned by weight to an invalid `backendRef` get `500`, per
  Gateway API; invalid means not found, not permitted, an unsupported kind,
  or an unresolved `ExternalBackend`.
- A rule whose valid backends have no ready endpoints returns `503`.
- The `MetricsAPI` telemetry source uses the first sample of a scalar or
  instant-vector result, so write queries that aggregate to one series.
- The simulator is a model. FCFS queues, independent replicas and the leak
  model are deliberate simplifications. Treat its numbers as relative
  comparisons, not production predictions.

## Repository layout

| Path | Contents |
|---|---|
| `pkg/bprg` | governor (stdlib only, no `time.Now`, no globals) |
| `internal/router` | immutable `CompiledRouter` and IR |
| `internal/proxy` | data plane: idempotency gate, body replay, TTFB/Buffered |
| `internal/controller` | reconciler, translator, status syncer, manager |
| `internal/observability`, `internal/telemetry` | metrics/OTLP; MetricsAPI poller |
| `internal/sim` | DES, baselines, regimes, gates and statistics |
| `internal/golden` | golden-vector replay |
| `internal/auth` | `AuthPolicy` engine: JWS/JWKS, RFC 9728, trusted headers |
| `internal/aiguard` | `AIGuardPolicy` engine: body cap, FIFO limiter, LLM inspection |
| `internal/credpool` | credential pools: slots, cooldowns, OAuth2 refresh (stdlib only) |
| `internal/aimodel` | model routing, catalog and schema translation (stdlib only) |
| `api/v1alpha1` | `ExonPolicy`, `ExternalBackend`, `AuthPolicy`, `AIGuardPolicy` and `ModelRouterPolicy` types |
| `cmd/exon`, `cmd/exonctl` | binaries |
| `config/` | CRDs, RBAC and the vendor-neutral deploy |
| `examples/` | `standalone-local`, `observability`, `k3s-tailscale-mcp-llm`, `multi-provider-byok` |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
