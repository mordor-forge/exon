# `exon` — Verification & Acceptance Test Suite

An implementation of `exon` is complete **only** when all five verification tiers below pass cleanly with `go test -race ./...`, `go vet ./...`, and `golangci-lint run` (zero warnings/errors).

---

## Tier 1: Deterministic Golden-Vector Parity (`pkg/bprg/golden_test.go` + `exonctl replay`)

Copy `golden_vectors.json` to `testdata/golden_vectors.json`.

### 1.1 Main 1,460-Event Multi-Phase Trace (All 6 Modes, 13 Checkpoints)
1. Parse `golden_vectors.json` (`config` flat `ablation_*` booleans mapped into `Config.Ablations`; `"active_tau"` and `"max_attempt_timeout"` decoded cleanly for both float and `"inf"` $\to$ `math.Inf(1)`).
2. Replay all `1,460` entries via `Governor.Observe(...)` in exact order.
3. At all **13 checkpoints** (`events` $\in \{32, 50, 64, 114, 194, 320, 434, 560, 738, 768, 784, 1058, 1458\}$), assert:
   - Exact `Mode` string equality (`INIT`, `SUPERCRIT`, `BLOCKED_INVERSION`, `SUBCRIT`, `DISABLED_SEPARATRIX`, `BLOCKED_OVERLOAD`).
   - `ActiveTauSecs`: `+Inf` if `"inf"`, else `|actual - expected| <= 1e-9`.
   - All 14 diagnostic floats (`MuHat`, `TFHatSecs`, `TSHatSecs`, `TMixHatSecs`, `CVMix2Hat`, `DeltaSep`, `TOnEstSecs`, `RhoEst`, `LeakEst`, `PredMuEc`, `PredTEcSecs`, `PredRhoEff`, `PredGEc`, `PredAWork`) match within `1e-9`.

### 1.2 Closed-Loop Utilization Deconvolution Check (`deconvolution_check`)
Feed `240` events (`i = 0..239`) to a default `Governor`:
- `outcome = OutcomeErr` if `i%5 == 0` else `OutcomeOk`
- `duration = 0.35 + 0.15*float64(i%3)` if `OutcomeErr` else `0.018`
- `rhoObs = 0.72 * gov.LaggedAWorkEst()`, `HasRho0 = true, RhoIsEffective = true, HasTOn = true (0.002), HasGammaLeak = true (0.05)`
- Assert at `events == 240`: `Mode == ModeSupercrit`, `|ActiveTauSecs - 0.020106555869| <= 1e-9`, `|RhoEst - 0.755354582191| <= 1e-9`.

### 1.3 Anti-Censoring Sampling Contract (`sampling_contract`)
Set `activeTau = 0.050` on a default `Governor`:
- `SampleTimeout(cfg.MaxAttempts - 1)` returns unbounded (`ok == false` / `+Inf`).
- Over `2,000` draws from `SampleTimeoutSecs(0)`: all in `[0.045, 30.0]`; jitter band `[0.045, 0.055]` fraction in `[0.89, 0.94]`; upper tail `> 0.055` fraction in `[0.06, 0.11]`; empirical `p50` in `[0.049, 0.051]`, `p90` in `[0.0535, 0.0565]`.
- Over `20,000` draws: fraction `> 0.15s` in `[0.010, 0.020]` (exact analytical value `0.014773`).

---

## Tier 2: Mathematical Property Tests, Race Detection, & Fuzzing (`pkg/bprg/properties_test.go`)

Run at least `1,000` randomized cases per property (`testing/quick` or deterministic seeded generator) covering all 8 invariants from `SPEC.md §2.1`:
1. `TestPropEq9S20PolynomialIdentity` — exact clearing identity & strict sign equivalence (`tol = scale*1e-10 + 1e-12`).
2. `TestPropStrongStallSubUnityReversal` — $\mu < 0.5, CV_s^2 = 0 \implies CV_{\mathrm{mix}}^2 > 1$.
3. `TestPropRenewalErrorGuardAndInversion` — $S_s \le S_f \implies \mu_{ec} \le \mu$ and $S_f < S_s \implies \mu_{ec} > \mu$.
4. `TestPropGoodputCancellationDominance` — exact $P_{\mathrm{fin}}$ cancellation within `1e-12` (both `FirstTryFree` values) and joint dominance.
5. `TestPropHyperExpFiniteKexAndWitness` — canonical rational witness (`1101/1901`, `419/1901` within `1e-12`) + randomized hyper-exponential dominance.
6. `TestPropPDeltaPoleMargin` — $\rho_{\mathrm{eff}} \in [0, 0.80] \implies 1 - \rho_{\mathrm{eff}} \ge 0.20, \text{DAF} \in [1, 5]$.
7. `TestPropClosedLoopLoadAndAccuracySafety` — randomized `Observe` traces with load guard on never publish `ActiveTau < +Inf` with `PredRhoEff > cfg.RhoCrit + 1e-12` or (when accuracy check applies) `PredMuEc > MuHat + 1e-9`.
8. `FuzzGovernorObserve` (`go test -fuzz=FuzzGovernorObserve -fuzztime=10s`) — arbitrary durations including `NaN`/`±Inf`/negatives/`1e6` never panic, never produce `NaN` snapshots, and keep `ActiveTau > 0`.
9. **Concurrency Race Test (`go test -race`):** `16` goroutines executing `100,000` concurrent `Handle.SampleTimeout` + `Handle.Observe` + `Handle.Snapshot` + `Registry.GetOrCreate` calls with zero data races.

---

## Tier 3: Real L7 HTTP/1.1, HTTP/2 (`RST_STREAM`), SSE Streaming, & Safety Integration Tests (`internal/proxy/`)

Execute real loopback `net/http` and HTTP/2 (`h2c` + TLS) test servers (NO fake sockets):

1. **`TestProxyHeavyTailGreyFailureHTTP2Cancel`:**
   - Two HTTP/2 upstream endpoints: replica A injects heavy-tail grey failures (`20%` stalls at `450ms` returning `503`), replica B healthy (`12ms`, `200 OK`), warmup `50` events.
   - Assert:
     - `exon` transitions to `SUPERCRIT`/`SUBCRIT` with finite `activeTau`;
     - Aborted stalled attempts trigger **real upstream `r.Context().Done()` cancellation** on the HTTP/2 server (`RST_STREAM` verified by server-side atomic cancel counter!);
     - `excludePreviousEndpoint` routes retries to replica B;
     - End-to-end clean goodput is **$\ge 2.5\times$** unreset baseline and error rate drops strictly below unreset $\mu$.
2. **`TestProxyFastFailErrorInversionBlocks`:**
   - Upstream returns fast `503` in `5ms` (`30%`) and healthy `200` in `80ms` (`70%`).
   - Assert governor enters `BLOCKED_INVERSION`, `activeTau == +Inf`, zero speculative aborts occur after warmup, and client error rate stays within `+2 pp` of baseline (no error inflation).
3. **`TestProxyNonIdempotentPostNeverRetried`:**
   - `POST /orders` without `Idempotency-Key` (and `POST` not in `allowNonStandardIdempotentMethods`) hits a slow `250ms` backend while `activeTau = 30ms`.
   - Assert upstream receives **strictly `1` request** (never aborted or duplicated).
   - Repeat with `Idempotency-Key: abc-123` header and small JSON body (`< maxRetryBodyBytes`): assert abort-and-retry DOES activate and replays the exact byte-identical request body!
   - Repeat with request body exceeding `maxRetryBodyBytes`: assert strictly `1` attempt streaming full body intact without truncation or OOM.
4. **`TestProxyStreamingSSEPreCommitVsPostCommit`:**
   - Upstream delays `300ms` before sending headers on attempt `0` (stall) and responds in `15ms` with `text/event-stream` emitting 5 chunks spaced `40ms` apart (`total = 215ms > activeTau = 35ms`) on attempt `1`.
   - Assert attempt `0` is cancelled before headers (`TTFB`), attempt `1` commits headers at `15ms`, **all 5 SSE chunks stream cleanly to the client without mid-stream abort**, and `OutcomeOk` is recorded!
5. **`TestProxyBufferedJSONRPCErrorClassification`:**
   - Enable `streaming.mode: Buffered` + `classifier.jsonRPCErrorAsErr: true`. Upstream returns HTTP `200 OK` with `{"jsonrpc":"2.0","error":{"code":-32000,"message":"busy"}}`.
   - Assert classified as `OutcomeErr` (terminal, increments `errMass` for Gate 1).
6. **`TestProxyClientDisconnectRecordsAbort`:**
   - Client cancels its HTTP request after `20ms` against a hung backend.
   - Assert `Governor.Snapshot().Events` increments by `1` and `exon_gateway_attempts_total{attempt_outcome="abort"}` increments by `1` (no survivorship bias!).
7. **`TestProxySecretAuthHeaderRedaction`:**
   - Configure `ExternalBackend` with `Authorization: Bearer super-secret-token`.
   - Assert upstream receives exact header, while captured logs, `/metrics`, and debug headers contain **zero occurrences** of `super-secret-token`.
8. **`TestProxyStandaloneHotReloadPreservesState`:**
   - Update standalone YAML adding a second endpoint while keeping policy config unchanged; trigger reload.
   - Assert zero failed in-flight requests and `Governor.Snapshot().Events` is preserved (not reset to `0`).

9. **`TestObservabilityOpenMetricsAndMetricsAPIPoller`:**
   - Scrape `/metrics` on a live proxy instance and validate valid OpenMetrics / Prometheus text format containing `exon_gateway_requests_total`, `exon_governor_mode`, `exon_governor_active_tau_seconds`.
   - Point `MetricsAPIPoller` at a mock `/api/v1/query` server (returning standard VictoriaMetrics / Prometheus instant-vector JSON `{"status":"success","data":{"resultType":"vector","result":[{"value":[1700000000,"0.62"]}]}}`) and verify `TelemetryProvider` parses `0.62`, handles HTTP 500/timeout by falling back cleanly to `SelfEstimated`, and never blocks request dispatch.
   - Verify OTLP exporter starts cleanly when `--otlp-endpoint` points to a local HTTP collector mock and drops silently without blocking when unreachable.

---

## Tier 4: Kubernetes Controller Reconciliation Tests (`internal/controller/`)

Using `controller-runtime` fake client (and `envtest` when `KUBEBUILDER_ASSETS` is present):
1. **`TestReconcileGatewayHTTPRouteAndPolicy`:** Reconcile `GatewayClass` + `Gateway` + `HTTPRoute` + `Service` + `EndpointSlice` + `ExonPolicy` → assert `GatewayClass` `Accepted=True`, `Gateway` `Programmed=True`, `HTTPRoute` `Accepted=True` + `ResolvedRefs=True`, `ExonPolicy` `Accepted=True`, and `CompiledRouter` contains the exact Pod IPs from `EndpointSlice`.
2. **`TestReconcilePolicyPrecedenceAndConflict`:**
   - `HTTPRoute(sectionName)` overrides `HTTPRoute` overrides `Service`.
   - Two `ExonPolicy` objects targeting the same `(HTTPRoute, sectionName)`: oldest `creationTimestamp` wins (`Accepted=True`), newer is marked `Accepted=False, Reason=Conflicted`.
3. **`TestReconcileCrossNamespaceReferenceGrant`:** Cross-namespace `backendRef` without `ReferenceGrant` is rejected (`ResolvedRefs=False`); adding `ReferenceGrant` flips to `ResolvedRefs=True`.
4. **`TestReconcileEndpointSliceRollingUpdatePreservesGovernor`:** Update `EndpointSlice` Pod IPs from `[10.0.0.1]` to `[10.0.0.2, 10.0.0.3]` → verify compiled endpoints update immediately while existing `GovernorHandle` event history is preserved.
5. **`TestReconcileStatusSyncWritesSnapshot`:** Drive observations on a route handle → run `statusSync` tick → assert `ExonPolicy.Status.Governors[0]` reflects live `Mode`, `ActiveTauSeconds`, `MuHat`, `CVMix2Hat`, `PredRhoEff`.
6. **`TestReconcileMissingSecretFailsClosed`:** Reference a missing `Secret` in `ExternalBackend` → assert `ResolvedRefs=False` and previously compiled healthy routes continue serving traffic unaffected.

---

## Tier 5: Microbenchmarks & Reproducible SOTA Simulation Gate (`exonctl`)

1. **Go Microbenchmarks (`go test -bench=. -benchmem ./pkg/bprg`):**
   - `BenchmarkGovernorObserve`: `< 80 ns/op`, **`0 allocs/op`**
   - `BenchmarkGovernorRecompute`: `< 2,000 ns/op`, **`0 allocs/op`**
   - `BenchmarkHandleSampleTimeout`: `< 25 ns/op`, **`0 allocs/op`**
   - `unsafe.Sizeof(Governor{})` + owned slice backing capacity at `B=32`: **$\le 2,560$ bytes** mutable state per route.
2. **CLI Replay Gate:**
   ```bash
   go run ./cmd/exonctl replay --input testdata/golden_vectors.json --tol 1e-9
   # Must exit 0 printing PASS (13/13 checkpoints, deconvolution_check, sampling_contract)
   ```
3. **Reproducible SOTA Benchmark Suite (`exonctl bench --seeds 24 --adversarial`):**
   Implements the paired CRN M/G/1$\times K$ ($K = 8$, `BASE_SEED = 20260601`, `max_attempts = 16`) discrete-event simulator with `NoReset`, `TailQuantileTB_p95`, `TailQuantileTB_p90`, `LubyRestart`, `LatOnlyEmpirical`, `LoadAwareHedge`, `AdaptiveOutlierBreaker`, and all 4 causal ablations across all 11 regimes (`R1..R11`) and 7 adversarial workloads (`Adv1..Adv7`), passing:
   - `R1_HeavyTail_GreyFailure`: $G_{ec} \ge 21.0\,\text{s}^{-1}$ ($\ge 8\times$ `NoReset`), $\mu_{ec} \le 3.0\%$
   - `R2_FastFail_ErrorInversion`: `BLOCKED_INVERSION`, $\mu_{ec} \le \mu_{\mathrm{NoReset}} + 0.5\,\text{pp}$
   - `R3_LightTail_HighOverhead`: $G_{ec} \ge 0.97 \cdot G_{\mathrm{NoReset}}$, `attempts/req <= 1.02`
   - `R4_NonStationary_MultiPhase`: $G_{ec} \ge 14.5\,\text{s}^{-1}$, $\mu_{ec} \le 13.5\%$
   - `R5_LeakyHighLoad_QueueStress`: $\rho_{\mathrm{eff}} \le 0.76 < 0.80$, $G_{ec} \ge 1.30\,\text{s}^{-1}$ (beats `NoLoadGuard`)
   - `R6_HighLoad_PromptCancel`: $G_{ec} \ge 14.5\,\text{s}^{-1}$ ($\ge 20\times$ `NoReset`, $\ge 6\times$ `LoadAwareHedge`), $\mu_{ec} \le 3.0\%$, $\rho_{\mathrm{eff}} \le 0.35$
   - `R7_Boundary_StickyReplica`: $G_{ec} \ge 25.0\,\text{s}^{-1}$, $\mu_{ec} \le 13.5\%$ (honest boundary: `AdaptiveOutlierBreaker` wins)
   - `R8_Boundary_CorrelatedOutage`: $G_{ec} \ge 0.95 \cdot G_{\mathrm{NoReset}}$, $\mu_{ec} \le \mu_{\mathrm{NoReset}}$
   - `R9_Trimodal_DelayedInversion`: $G_{ec} \ge 8.5\,\text{s}^{-1}$ (beats `LatOnly`, `LoadAwareHedge`), $\mu_{ec} \le 21.0\%$
   - `R10_NoTelemetry_SelfEst`: $\rho_{\mathrm{eff}} \le 0.72$, `attempts/req <= 1.05`, $G_{ec} \ge 1.70\,\text{s}^{-1}$ ($\ge 2.0\times$ `NoLoadGuard`)
   - `R11_NearSeparatrix_OverheadBarrier`: $G_{ec} \ge 0.97 \cdot G_{\mathrm{NoReset}}$, `attempts/req <= 1.10`
   - `Adv1..Adv7`: `Adv1` `abort <= 0.02`; `Adv2` `abort <= 0.03`; `Adv3` $\mu_{ec} \le 0.10, G_{ec} \ge 25.0$; `Adv4` $\rho_{\mathrm{eff}} \le 0.78$; `Adv5` `SUBCRIT` $G_{ec} \ge 11.0, \mu_{ec} \le 16.0\%$; `Adv6` `0` false `BLOCKED_INVERSION` final modes; `Adv7` $G_{ec} \ge 9.0, \mu_{ec} \le \mu_{\mathrm{NoReset}}$.
4. **Multi-Arch Build Sanity:**
   - `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...`
   - `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...`
   - `kubectl apply --dry-run=client` (or schema validation) passes on all manifests under `config/` and `examples/`.
