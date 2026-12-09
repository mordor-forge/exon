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
             │   ▲
             │   └── CompiledRouter (immutable, swapped atomically)
             ▼
        GovernorTable ──> per-rule BPRG ── Observe(outcome, elapsed, t_on, rho)
```

- **Controller** (`exon serve`): watches GatewayClass, Gateway, HTTPRoute,
  Service, EndpointSlice, ReferenceGrant, Secret metadata and the exon CRDs
  `ExonPolicy` and `ExternalBackend`. It compiles them into an immutable router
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
  `rule`.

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

### `ExternalBackend` (short name `extb`)

An out-of-cluster upstream usable as an HTTPRoute `backendRef`
(`group: exon.mordor-forge.io`, `kind: ExternalBackend`).

- `endpoints[]`: `url` (`http(s)://host[:port]`) and `weight`.
- `tls`: `caSecretRef` (`name` required, `key` defaults to `ca.crt`),
  `serverName`, `insecureSkipVerify`.
- `authHeaders[]`: header, prefix and `secretKeyRef` (`name` and `key` both
  required), injected upstream and never logged.
- `transport`: `enableH2C`, `maxIdleConnsPerHost`, `dialTimeout`.

When a referenced Secret disappears, exon keeps serving the last-known-good
pool.

## Standalone mode

```sh
go run ./cmd/exon standalone --config examples/standalone-local/routes.yaml
```

The YAML schema mirrors the IR: `listen`, `routes[].rules[]` with matches and
`policy`, `backends[]`, and `policies[]` that use the same fields as
`ExonPolicy.spec`. The file reloads on `SIGHUP` and on content change (polled
every `--reload-interval`). See
[`examples/standalone-local/`](examples/standalone-local/).

## Observability

| Kind | Details |
|---|---|
| Prometheus metrics (`:9090/metrics`) | Gateway: `exon_gateway_requests`, `exon_gateway_attempts`, `exon_gateway_request_duration_seconds`, `exon_gateway_unmatched_requests`, `exon_router_reloads`. Per-rule governor gauges: `exon_governor_mode`, `exon_governor_active_tau_seconds`, `exon_governor_timer_active`, `exon_governor_mu_hat`, `exon_governor_t_f_hat_seconds`, `exon_governor_t_s_hat_seconds`, `exon_governor_delta_sep`, `exon_governor_rho_est`, `exon_governor_leak_est`, `exon_governor_pred_rho_eff`, `exon_governor_pred_a_work`, `exon_governor_pred_goodput_per_second`, `exon_governor_events`. |
| OTLP/HTTP | Metrics and spans, enabled with `--otlp-endpoint` or `OTEL_EXPORTER_OTLP_ENDPOINT` |
| [`examples/observability/`](examples/observability/) | `VMServiceScrape`, `ServiceMonitor`, an OTLP env patch, and `alerts.yaml` (sustained `BLOCKED_OVERLOAD` or `BLOCKED_INVERSION`, predicted utilization near `rho_crit`, high abort rate, unavailable requests, router reload failures) |

## exonctl

```sh
exonctl replay  --input testdata/golden_vectors.json --tol 1e-9   # exit 0 = parity
exonctl bench   --seeds 24 --adversarial [--regimes R1,Adv3] [--format md|json] [--output f]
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

`make simbench` runs `exonctl bench --seeds 24 --adversarial`: 18 workloads ×
12 policies × 24 seeds. It takes about 9 s on 24 threads and is
deterministic.

### Method

- **Simulator** (`internal/sim`): a paired common-random-numbers M/G/1×K
  discrete-event simulator.
  - K = 8 FCFS single-server replicas, Poisson arrivals (thinned for
    time-varying rates), `BASE_SEED = 20260601`, `max_attempts = 16`.
  - Attempt `i` of request `r` draws everything (replica pick, service time,
    outcome, rebind jitter) from `SplitMix64(seed, r, i+2)`. Every policy
    therefore sees the same arrivals and the same first attempts, and seeds
    are paired across policies.
- **Client view.** The client timer includes queueing time.
  - A retry pays rebind overhead `t_on·U(0.5, 1.5)` and avoids already-tried
    replicas.
  - Errors are terminal. Only timer aborts restart.
- **Leaky cancellation.** An aborted in-service attempt keeps its server busy
  for `leak × remaining`. An aborted queued attempt leaves a ghost job of
  `leak × service`. This is how HTTP/1.1 or uncooperative backends behave;
  HTTP/2 `RST_STREAM` with cooperative handlers corresponds to a small leak.
- **What the governor sees** is exactly what the proxy would see: outcome,
  elapsed time, `t_on` on retries, and, when the regime has telemetry,
  utilization polled every 5 s and fed as `rho` with `RhoIsEffective=true`.
- **Metrics.**
  - `G_ec` = successful requests / Σ end-to-end latency, i.e.
    `(1-mu_ec)/E[T]`.
  - `mu_ec` = (errors + requests unfinished at the hard stop) / requests.
  - `rho_eff` = busy time including ghost work / (K × window).
  - Also reported: attempts per request, abort rate and p99 latency.
- **Statistics.** Each regime reports the paired per-seed `G_ec` difference
  between exon-BPRG and every other policy, with a 95% t interval, a paired
  t-test p-value, a Wilcoxon signed-rank p-value and seeds won.
- **Baselines**, each tuned as described in the spec:
  - `TailQuantileTB_p95` / `_p90`: censored windowed quantile timer with a
    10% token-bucket retry budget.
  - `LubyRestart`: unit = 2× median.
  - `LatOnlyEmpirical`: censored KM renewal-optimal τ, ignoring outcome and
    load.
  - `LoadAwareHedge`: p95 hedge, 10% budget, suppressed above 50%
    utilization.
  - `AdaptiveOutlierBreaker`: p99 timer plus Envoy-style outlier ejection.
- **Causal ablations:** `NoGate1`, `NoOverheadTerm`, `PureExp` (unjittered
  exponential timer model) and `NoLoadGuard`.

### Results (24 seeds, all 18 regimes pass every spec gate)

| Regime | exon-BPRG G_ec | mu_ec | NoReset G_ec | best tuned baseline: G_ec (mu_ec) | paired diff vs it [95% CI] | modal mode | gates |
|---|---:|---:|---:|---|---|---|---|
| R1_HeavyTail_GreyFailure | 25.38 | 0.0019 | 0.68 | LubyRestart 26.07 (0.0061) | -0.69 [-1.15, -0.24] | SUPERCRIT | 3/3 |
| R2_FastFail_ErrorInversion | 2.96 | 0.3501 | 2.96 | TailQuantileTB_p95 3.32 (0.3747) | -0.36 [-0.39, -0.33] | BLOCKED_INVERSION | 2/2 |
| R3_LightTail_HighOverhead | 14.67 | 0.0100 | 14.67 | LoadAwareHedge 14.68 (0.0100) | -0.01 [-0.01, -0.00] | DISABLED_SEPARATRIX | 2/2 |
| R4_NonStationary_MultiPhase | 21.57 | 0.0007 | 0.99 | LubyRestart 21.75 (0.0000) | -0.18 [-1.06, +0.70] | SUBCRIT | 2/2 |
| R5_LeakyHighLoad_QueueStress | 1.89 | 0.0101 | 2.42 | TailQuantileTB_p95 2.42 (0.0102) | -0.53 [-0.60, -0.47] | BLOCKED_OVERLOAD | 3/3 |
| R6_HighLoad_PromptCancel | 27.17 | 0.0057 | 0.14 | LubyRestart 33.36 (0.0059) | -6.19 [-8.52, -3.87] | SUPERCRIT | 5/5 |
| R7_Boundary_StickyReplica | 29.55 | 0.0079 | 11.30 | LubyRestart 30.62 (0.0155) | -1.08 [-1.44, -0.71] | SUPERCRIT | 2/2 |
| R8_Boundary_CorrelatedOutage | 12.25 | 0.0201 | 12.65 | LoadAwareHedge 12.65 (0.0201) | -0.41 [-0.46, -0.35] | SUBCRIT | 2/2 |
| R9_Trimodal_DelayedInversion | 10.38 | 0.0075 | 0.29 | LubyRestart 11.63 (0.0005) | -1.25 [-3.13, +0.63] | SUPERCRIT | 4/4 |
| R10_NoTelemetry_SelfEst | 2.41 | 0.0100 | 2.42 | LoadAwareHedge 2.43 (0.0100) | -0.02 [-0.02, -0.01] | BLOCKED_OVERLOAD | 4/4 |
| R11_NearSeparatrix_OverheadBarrier | 19.10 | 0.0101 | 19.14 | AdaptiveOutlierBreaker 19.37 (0.0100) | -0.28 [-0.34, -0.21] | DISABLED_SEPARATRIX | 2/2 |
| Adv1_BurstyLightTail | 21.66 | 0.0102 | 21.67 | LoadAwareHedge 21.79 (0.0102) | -0.12 [-0.15, -0.09] | DISABLED_SEPARATRIX | 1/1 |
| Adv2_SlowDrift | 11.10 | 0.0099 | 11.10 | LoadAwareHedge 11.10 (0.0099) | -0.00 [-0.01, +0.00] | DISABLED_SEPARATRIX | 1/1 |
| Adv3_ErrorBurstStorm | 26.76 | 0.0064 | 0.82 | LubyRestart 28.42 (0.0112) | -1.65 [-2.30, -1.01] | SUPERCRIT | 2/2 |
| Adv4_LoadSurgeLeaky | 0.65 | 0.0105 | 0.74 | TailQuantileTB_p95 0.79 (0.0103) | -0.14 [-0.16, -0.12] | BLOCKED_OVERLOAD | 1/1 |
| Adv5_SubcriticalSlowErrors | 11.18 | 0.0034 | 7.14 | LatOnlyEmpirical 11.48 (0.0148) | -0.30 [-0.38, -0.23] | SUBCRIT | 3/3 |
| Adv6_RareFastErrors | 24.90 | 0.0077 | 0.69 | LubyRestart 26.92 (0.0068) | -2.02 [-3.16, -0.88] | SUPERCRIT | 1/1 |
| Adv7_ParetoTailSlowErrors | 22.92 | 0.0001 | 9.29 | LubyRestart 24.69 (0.0000) | -1.77 [-2.69, -0.85] | SUPERCRIT | 2/2 |

Robustness across all 18 regimes:

| Policy | geo-mean G_ec / NoReset | worst G_ec / NoReset (regime) | regimes < 0.97x NoReset | worst mu_ec - mu_NoReset (regime) | max rho_eff |
|---|---:|---|---:|---|---:|
| **exon-BPRG** | **3.90x** | 0.781x (R5) | 3 | +0.0023 (Adv6) | 0.614 |
| NoReset | 1.00x | 1.000x | 0 | +0.0000 | 0.734 |
| TailQuantileTB_p95 | 1.22x | 0.915x (R3) | 4 | +0.0246 (R2) | 0.631 |
| TailQuantileTB_p90 | 1.23x | 0.894x (R3) | 4 | +0.0310 (R2) | 0.623 |
| LubyRestart | 2.14x | 0.023x (R10) | 8 | +0.1017 (R2) | 0.899 |
| LatOnlyEmpirical | 1.54x | 0.054x (R10) | 5 | +0.5863 (R2) | 0.960 |
| LoadAwareHedge | 1.02x | 1.000x | 0 | +0.0011 (R2) | 0.733 |
| AdaptiveOutlierBreaker | 0.60x | 0.013x (R10) | 8 | +0.0143 (R2) | 0.655 |
| Abl-NoGate1 | 3.97x | 0.778x (R5) | 3 | +0.0570 (R2) | 0.615 |
| Abl-NoOverheadTerm | 3.90x | 0.782x (R5) | 3 | +0.0023 (Adv6) | 0.614 |
| Abl-PureExp | 3.16x | 0.927x (Adv4) | 1 | +0.0037 (Adv6) | 0.573 |
| Abl-NoLoadGuard | 3.42x | 0.311x (R10) | 4 | +0.0022 (Adv6) | 0.857 |

### Reading the results honestly

- **exon-BPRG is not the per-regime winner.** In every regime some tuned
  baseline, most often `LubyRestart`, has a higher mean `G_ec`. The gap is
  significant at p < 0.05 in 15 of 18 regimes. The largest gap is R6, by
  6.2/s.
- **Its value is robustness.** It has the best geometric-mean gain over
  NoReset (3.9×). It never adds more than 0.0023 to `mu_ec`, and it is the
  only policy that captures most of the heavy-tail gains without collapsing
  elsewhere.
  - LubyRestart, the strongest per-regime baseline, falls to 0.02× NoReset
    under leaky high load (R10) and adds +0.10 `mu_ec` under fast-error
    inversion (R2).
  - LatOnlyEmpirical adds +0.59 `mu_ec` in R2.
  - The safe baselines (TailQuantile, LoadAwareHedge) barely move off
    NoReset.
- **Where exon-BPRG loses to NoReset:**
  - R5 (0.78×, leaky high load with MetricsAPI telemetry);
  - Adv4 (0.88×, leaky load surges);
  - R8 (0.968×, pool-wide brownouts).

  All three are within their gates. The load guard engages, but only after
  some resets have already added leaked work. With telemetry, `rho` starts
  low, so the governor resets more before the guard trips, and does worse
  (R5) than the self-estimated variant (R10, 0.997×). Its `1/(1-rho)` queue
  model also does not capture the head-of-line blocking that ghost jobs cause
  in FCFS queues.
- **Ablations:**
  - `PureExp` (no jitter or deep-probe correction) costs the most gain
    (3.16×), yet it has the best worst case (0.93×).
  - `NoLoadGuard` collapses under leaky load (0.31× in R10).
  - `NoGate1` gains slightly more `G_ec` overall but raises `mu_ec` by 0.057
    in R2. Gate 1 trades goodput for accuracy by design.
  - `NoOverheadTerm` is indistinguishable from the full governor except near
    the separatrix (R11).

### Regime parameters and calibration notes

The spec fixes the gates and leaves the workloads to the implementation, so
they were calibrated to physically plausible values. Each regime is defined in
[`internal/sim/regimes.go`](internal/sim/regimes.go) with its description.
`greyFailure(m, σ, p_stall, m_stall, σ_stall, p_err, m_err)` draws a lognormal
fast path, an independent stall with probability `p_stall`, and errors with
probability `p_err` at median latency `m_err`.

Calibration choices that affect the outcome:

1. **Gate 1 compares means.** `t_F` is the mean success latency including
   the heavy tail, so any error class with `mu_hat > 1%` that is faster than
   the tail-inflated mean triggers `BLOCKED_INVERSION`. This holds even when
   resets would still help, because Gate 1 compares means, not conditional
   latencies. R1, R6 and Adv6 therefore keep fast errors at or below 1% and
   0.5%. Regimes with many errors (R4, Adv3) make them slow 504s.
2. **R4 and Adv3 use λ = 3/s and leak 0.05**, i.e. cooperative HTTP/2
   cancellation. With leak 0.15 at λ ≥ 3, queueing inflates fast-path latency
   and the self-estimated leak heuristic misfires (`leak_est` ≈ 0.93). That
   causes `BLOCKED_OVERLOAD` episodes: Adv3 falls to about 12/s, below its
   25/s gate.
3. **R5 and R10 are one workload:** λ = 40/s, 80% leak, offered load about
   0.56. They differ only in telemetry, which isolates the
   MetricsAPI-versus-self-estimate effect above.
4. **R11** uses a 0.75·Exp(35 ms) / 0.25·Exp(80 ms) hyperexponential with
   30 ms rebind overhead. FCFS queueing inflates the CV² the governor
   observes, so the service-time CV² must sit just above 1 for the
   overhead-adjusted separatrix to bind.
5. **R8 couples the outcome coin to the request**
   (`Rand.RequestUniform`). R8's 2% errors are independent of latency, so
   this leaves every policy's error rate unchanged. With independent
   per-attempt coins, the strict `mu_ec ≤ mu_NoReset` gate compared
   Monte-Carlo noise: a 2·10⁻⁵ difference over about 140k requests.
   Regimes whose outcome correlates with latency (R2, R9, Adv5, Adv7) keep
   per-attempt coins, so a retry really can escape a slow error.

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
| `api/v1alpha1` | `ExonPolicy` and `ExternalBackend` types |
| `cmd/exon`, `cmd/exonctl` | binaries |
| `config/` | CRDs, RBAC and the vendor-neutral deploy |
| `examples/` | `standalone-local`, `observability`, `k3s-tailscale-mcp-llm` |
