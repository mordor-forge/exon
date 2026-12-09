# `exon` — Go Architecture, Concurrency, & Deep-Module Design

This document specifies the modular Go repository architecture for `github.com/mordor-forge/exon`. Every boundary follows **deep-module design**: complex statistical estimation, Kubernetes reconciliation, and HTTP/2 cancellation state live behind narrow, deterministic, easily testable interfaces.

---

## 1. Repository & Package Layout

```text
exon/
├── go.mod                                # module github.com/mordor-forge/exon (Go 1.24+)
├── Makefile                              # generate (CRDs/deepcopy), test, race, bench, lint, docker-buildx
├── Dockerfile                            # Multi-stage CGO_ENABLED=0 static build (amd64 + arm64) on distroless:nonroot
├── README.md                             # Quickstart (standalone + k8s), architecture, benchmarks
├── AGENTS.md                             # <= 3,000 bytes agent build/test/convention brief
├── CLAUDE.md                             # @AGENTS.md
├── cmd/
│   ├── exon/
│   │   └── main.go                       # Subcommands: `serve` (K8s controller + proxy) and `standalone` (YAML proxy)
│   └── exonctl/
│       └── main.go                       # Subcommands: `replay`, `bench`, `inspect`
├── pkg/
│   └── bprg/                             # ZERO external deps (stdlib only); pure deterministic BPRG engine
│       ├── config.go                     # Config, DefaultConfig(), Validate(), AblationFlags
│       ├── tables.go                     # Immutable BinTables (edges, midpoints, BxB probe & exp matrices)
│       ├── rng.go                        # RngSource interface + DeterministicRng (Xoshiro256++ / SplitMix64)
│       ├── governor.go                   # Governor (Observe, flushDecay, recompute, SampleTimeout, Snapshot)
│       ├── handle.go                     # Concurrency-safe GovernorHandle (lock-free SampleTimeout + short Mutex Observe)
│       ├── registry.go                   # PartitionedRegistry (shared *BinTables, bounded cardinality, key-preserving reload)
│       ├── golden_test.go                # Exact replay tests against testdata/golden_vectors.json (tol <= 1e-9)
│       ├── properties_test.go            # All 8 mathematical invariants + fuzzing
│       └── bench_test.go                 # Go microbenchmarks (Observe, Recompute, SampleTimeout, allocs/op)
├── api/
│   └── v1alpha1/                         # Kubernetes CRDs (kubebuilder markers -> controller-gen manifests)
│       ├── groupversion_info.go          # Group exon.mordor-forge.io, Version v1alpha1
│       ├── exonpolicy_types.go           # ExonPolicy Spec + Status + PrinterColumns + CEL validations
│       ├── externalbackend_types.go      # ExternalBackend Spec + Status
│       └── zz_generated.deepcopy.go      # Generated via controller-gen
├── internal/
│   ├── router/                           # Pure routing IR & lock-free compiled router (no k8s runtime dependency!)
│   │   ├── ir.go                         # SnapshotIR, RouteRule, BackendPool, Endpoint, PolicyConfig
│   │   ├── compiler.go                   # Compiles IR -> immutable CompiledRouter; validates precedence & conflicts
│   │   ├── matcher.go                    # Hostname + Path (Exact > PathPrefix length) + Header + Method matcher
│   │   └── picker.go                     # Weighted endpoint picker with excludePreviousEndpoint cycling
│   ├── proxy/                            # L7 HTTP/1.1 + HTTP/2 + h2c + gRPC + SSE reverse proxy
│   │   ├── server.go                     # HTTP/HTTPS listener lifecycle, TLS SNI hot-reload, graceful drain
│   │   ├── handler.go                    # Idempotency gate, bounded body replay, TTFB vs Buffered BPRG loop
│   │   ├── classifier.go                 # HTTP status, gRPC status trailer, optional bounded JSON-RPC error peek
│   │   ├── transport.go                  # Per-backend http.RoundTripper pool (TLS CA, h2c, dial timeout, RST_STREAM)
│   │   └── standalone.go                 # Standalone YAML loader + SIGHUP hot-reload compiling directly into router.SnapshotIR
│   ├── controller/                       # Kubernetes controller-runtime reconcilers
│   │   ├── manager.go                    # Manager wiring: watches GatewayClass, Gateway, HTTPRoute, ExonPolicy,
│   │   │                                 # ExternalBackend, EndpointSlice, Service, Secret, ReferenceGrant
│   │   ├── translator.go                 # Translates live K8s objects -> router.SnapshotIR + per-object Status updates
│   │   ├── status_sync.go                # Throttled (10s / on-mode-change) ExonPolicy.status patcher
│   │   └── controller_test.go            # Fake-client & envtest reconciliation + conflict + EndpointSlice tests
│   ├── telemetry/
│   │   └── metrics_api_poller.go         # Vendor-neutral /api/v1/query poller (VictoriaMetrics, Prometheus, Mimir, Thanos)
│   ├── observability/
│   │   ├── openmetrics.go                # Bounded-cardinality OpenMetrics /metrics exporter
│   │   └── otlp.go                       # Optional OTLP/HTTP metrics & W3C trace exporter (off by default)
│   └── sim/                              # Discrete-event M/G/1xK simulator & SOTA baselines for `exonctl bench`
│       ├── des.go                        # Paired CRN FCFS replica-queue simulator
│       ├── baselines.go                  # NoReset, TailQuantileTB, LubyRestart, LatOnly, LoadAwareHedge, OutlierBreaker
│       └── regimes.go                    # R1..R11 + Adv1..Adv7 + Wilcoxon/t-test/95% CI stats
├── config/
│   ├── crd/bases/                        # Generated CRD YAML manifests (ExonPolicy, ExternalBackend)
│   ├── rbac/                             # Least-privilege ClusterRole, ServiceAccount, ClusterRoleBinding
│   └── deploy/                           # Vendor-neutral Deployment, Service, GatewayClass (standard scrape annotations only)
├── examples/
│   ├── standalone-local/                 # Minimal standalone routes.yaml + docker/local test guide
│   ├── observability/                    # Optional scrape manifests: vmservicescrape.yaml (VictoriaMetrics) & servicemonitor.yaml (Prometheus)
│   └── k3s-tailscale-mcp-llm/            # Generic Kustomize overlay: Tailscale Ingress/ProxyGroup -> exon -> MCP & LLM pools
└── testdata/
    └── golden_vectors.json               # Canonical 1,460-event multi-phase trace & checkpoints
```

---

## 2. Dependency Direction & Isolation

```mermaid
flowchart TD
    GW["cmd/exon"] --> CTRL["internal/controller (K8s watches -> SnapshotIR)"]
    GW --> PRX["internal/proxy (HTTP/1.1, HTTP/2, SSE, BPRG loop)"]
    GW --> OBS["internal/observability (OpenMetrics + optional OTLP)"]
    GW --> TEL["internal/telemetry (vendor-neutral MetricsAPI poller)"]
    CTL["cmd/exonctl"] --> SIM["internal/sim (DES + SOTA baselines)"]
    CTL --> BPRG["pkg/bprg (ZERO external deps, pure Go)"]
    CTRL --> API["api/v1alpha1 (CRDs)"]
    CTRL --> RTR["internal/router (immutable CompiledRouter)"]
    PRX --> RTR
    PRX --> BPRG
    PRX --> OBS
    PRX --> TEL
    SIM --> BPRG
```

**Hard Architectural Rules:**
1. `pkg/bprg` imports **ONLY** the Go standard library (`errors`, `math`, `math/bits`, `sort`, `sync`, `sync/atomic`, `time` for `Duration` conversion helpers only — never `time.Now()`).
2. `internal/router` imports **ONLY** Go stdlib + `pkg/bprg` (zero `k8s.io/*` imports!). Both `exon serve` (Kubernetes) and `exon standalone` (YAML) compile into the exact same `router.SnapshotIR`, guaranteeing 100% behavioral parity between local tests and live cluster runs.
3. `internal/proxy` never calls the Kubernetes API server on the request path. Every lookup reads a lock-free `atomic.Pointer[router.CompiledRouter]`.
4. `config/deploy/` never hard-depends on Prometheus Operator CRDs or VictoriaMetrics Operator CRDs; both are cleanly separated into `examples/observability/`.

---

## 3. Concurrency, State Preservation, & Hot-Path Design

### 3.1 Lock-Free Data Plane & State-Preserving Reconciler Swaps

```mermaid
flowchart LR
    K8S["K8s Informers (HTTPRoute, ExonPolicy, EndpointSlice, Secret)"]
    K8S -->|"Debounced 100ms reconcile"| TR["Translator -> SnapshotIR"]
    TR -->|"Compile (reuses existing *GovernorHandle by RouteKey)"| CR["New Immutable CompiledRouter"]
    CR -->|"atomic.Pointer.Store()"| PTR["routerPtr"]

    REQ["Incoming HTTP/2 Request"] -->|"atomic.Pointer.Load() (0 locks)"| PTR
    REQ -->|"Handle.SampleTimeout() (atomic.Uint64, 0 locks)"| GH["*bprg.GovernorHandle"]
    REQ -->|"attempt end / defer cancel (short Mutex < 80ns)"| GH
```

1. **Zero-Allocation `pkg/bprg` Hot Path:**
   - All temporary KM/prefix arrays inside `Governor.recompute()` (`c`, `n`, `pf`, `ps`, `pfNorm`, `psNorm`, `pMix`, `cumPf`, `cumPs`, `cumMf`, `cumMs`) live as **fixed-capacity scratch slices/arrays pre-allocated once on `Governor` construction** (sized to `cfg.NBins`). Result: **`0 allocs/op`** on `Observe`, `recompute`, and `SampleTimeout`!
   - `GovernorHandle` publishes `(activeTauBits atomic.Uint64, mode atomic.Uint32)` after every `recompute()`.
   - `GovernorHandle.SampleTimeout(attemptIdx)` reads `activeTauBits.Load()` lock-free and draws jitter/probes from a `sync.Pool` of `*DeterministicRng` (seeded atomically via SplitMix64 on pool miss) — zero mutex contention across thousands of concurrent goroutines!
2. **Preserving Learned Distributions Across Pod Rolling Restarts:**
   - Each compiled route rule is assigned a stable `RouteKey` (`"<namespace>/<routeName>/<ruleIndexOrSection>"`).
   - When an `EndpointSlice` changes (e.g., an upstream Pod restarts or scales from 2→3 replicas) or an unrelated route is edited, `PartitionedRegistry.GetOrCreate(key, cfg)` **reuses the existing `*GovernorHandle`** if `Config` is unchanged, preserving all learned Kaplan–Meier survival statistics!
   - Only when a route's `bprg.Config` fields actually change (e.g., operator edits `rhoCrit` or `defaultLeakPrior`) does the registry construct a fresh `*GovernorHandle` with the new `*BinTables`; deleted routes are evicted cleanly after the atomic pointer swap.

### 3.2 HTTP/2 `RST_STREAM` Cancellation & Streaming Lifecycle

1. **Transport Configuration (`internal/proxy/transport.go`):**
   - Upstream connections use a per-backend `*http.Transport` configured with `ForceAttemptHTTP2: true`, `MaxIdleConnsPerHost`, `DialContext` timeout (`dialTimeout`), and optional `http2.Transport` (`AllowHTTP: true` + `DialTLSContext` plain TCP dialer) when `ExternalBackend.spec.transport.enableH2C == true`.
   - When `attemptCtx, cancel := context.WithTimeout(reqCtx, tau)` fires mid-flight, Go's `net/http` immediately cancels the upstream round-trip:
     - On HTTP/2 / gRPC: transmits `RST_STREAM(CANCEL)` on the stalled stream without tearing down healthy sibling streams on the same TCP connection!
     - On HTTP/1.1: closes the stalled upstream TCP connection cleanly so it is never returned poisoned to the idle pool.
2. **Pre-Commit vs. Post-Commit Streaming Safety:**
   - A lightweight `attemptTracker` records `startedAt := clock.Now()` and installs a `defer` guard before calling `transport.RoundTrip(attemptReq)`.
   - **Abort on timer expiration (`errors.Is(err, context.DeadlineExceeded)` while `reqCtx.Err() == nil`):** disarms `defer`, records `OutcomeAbort` with `elapsed`, computes rebind `tOn` across dispatch of the next attempt, adds the failed endpoint ID to `excludedEndpoints`, and retries (up to `maxAttempts`, where final attempt runs with `reqCtx` directly and no BPRG timeout).
   - **Abort on downstream client disconnect (`reqCtx.Err() != nil`):** `defer` records `OutcomeAbort` with actual `elapsed`, preventing survivorship bias, and returns cleanly without writing a response.
   - **Immediate transport dial error before bytes sent (`retryTransportErrors == true`):** if `net.OpError` occurs on `dial` (connection refused / pod terminating race before upstream received request), fails over immediately to an alternate healthy endpoint (counted under `exon_gateway_attempts_total{attempt_outcome="transport_err"}`, bounded by `maxAttempts`, without polluting service-time KM bins with sub-millisecond ECONNREFUSED spikes).
   - **Headers received (`err == nil`):**
     - In `TTFB` mode: classify response headers (`statusCode`, `Grpc-Status` if already present), record `OutcomeOk` or `OutcomeErr` with `time.Since(startedAt)`, copy response headers, `w.WriteHeader(resp.StatusCode)`, and stream body via `copyWithFlush` (flushing immediately for `text/event-stream`, `application/grpc`, or `Content-Length < 0` chunked streams!).
     - In `Buffered` mode: read response body bounded by `maxResponseBufferBytes + 1` under the same `attemptCtx`; if body fits, run classifier (including optional `jsonRPCErrorAsErr` check), record `OutcomeOk`/`OutcomeErr` with full elapsed time, write headers + body. If body exceeds buffer cap, disarm timeout, record `OutcomeOk`, write headers + peeked prefix + remaining stream.

---

## 4. Kubernetes Controller & Security Boundaries

### 4.1 Reconciliation Triggers & Debouncing
A single `controller-runtime` reconciler (`GatewayReconciler`) watches:
- Primary: `GatewayClass`, `Gateway`, `HTTPRoute`, `ExonPolicy`, `ExternalBackend`
- Supporting (mapped to trigger a global snapshot rebuild): `EndpointSlice`, `Service`, `ReferenceGrant`, and `Secret`s **explicitly referenced** by watched `Gateway` TLS listeners, `ExonPolicy` `MetricsAPI` auth, or `ExternalBackend` auth/CA specs (filtered by predicate so unrelated cluster Secrets are never cached or read!).
- Debounces bursty cluster events (`100ms` coalescing window) before compiling a new `CompiledRouter` and updating Gateway/HTTPRoute/ExonPolicy `.status` conditions via `Status().Patch()`.

### 4.2 Least-Privilege RBAC & Secret Hygiene
- **ClusterRole (read-only on networking + status write only on Gateway API & Exon CRDs):**
  - `get, list, watch`: `gatewayclasses`, `gateways`, `httproutes`, `referencegrants`, `exonpolicies`, `externalbackends`, `services`, `endpointslices`, `namespaces`, `secrets` (documented option to scope `secrets` via Role in watched namespaces only!).
  - `update, patch`: `gatewayclasses/status`, `gateways/status`, `httproutes/status`, `exonpolicies/status`, `externalbackends/status`, and `coordination.k8s.io/leases` (when `--leader-elect` is enabled).
- **Zero secret leakage:**
  - `ExternalBackend.spec.authHeaders` values are resolved from `Secret`s in memory only, injected directly onto outbound `http.Request.Header`, and redacted from all structured logs, debug headers, and CRD `.status` objects.
- **Container hardening:**
  - Static Go binary (`CGO_ENABLED=0`), `gcr.io/distroless/static-debian12:nonroot`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities: { drop: ["ALL"] }`.

---

## 5. Deep-Module Seams (Strictly Minimal)

Only four interfaces are introduced where concrete implementations genuinely vary across tests and production:

| Seam | Package | Purpose | Implementations |
| :--- | :--- | :--- | :--- |
| `RngSource` | `pkg/bprg` | Deterministic vs. pooled runtime randomness | `DeterministicRng` (Xoshiro256++), `ScriptedRng` (unit tests) |
| `Clock` | `internal/proxy` | Deterministic virtual time vs. real monotonic clock | `RealClock`, `FakeClock` (deterministic proxy tests) |
| `TelemetryProvider` | `internal/telemetry` | Optional `/api/v1/query` cluster utilization scrape vs. telemetry-free mode | `NoopTelemetry` (`SelfEstimated`), `MetricsAPIPoller` (VictoriaMetrics / Prometheus / Mimir / Thanos) |
| `BackendTransportFactory` | `internal/proxy` | Real HTTP/2/TLS transports vs. mock round-trippers | `HTTPTransportFactory`, `MockRoundTripper` (integration tests) |

Internal statistical routines (KM pass, Efron completion, Gate 1/2, P-Delta candidate search) are **private functions inside `pkg/bprg`**, keeping the public API small, auditable, and rock-solid.
