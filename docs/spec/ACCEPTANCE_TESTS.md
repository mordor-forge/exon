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
   A paired common-random-numbers (CRN) M/G/1$\times K$ discrete-event simulator (`internal/sim`) runs `exon-BPRG`, the 7 baselines (`NoReset`, `TailQuantileTB_p95`, `TailQuantileTB_p90`, `LubyRestart`, `LatOnlyEmpirical`, `LoadAwareHedge`, `AdaptiveOutlierBreaker`) and the 4 causal ablations (`NoGate1`, `NoOverheadTerm`, `PureExp`, `NoLoadGuard`) on 11 regimes (`R1..R11`, `N_SEEDS = 24`) and 7 adversarial workloads (`Adv1..Adv7`, `N_SEEDS = 12`, i.e. `--seeds/2`, overridable with `--adv-seeds`). `exonctl bench` exits non-zero if any gate below fails.

   **3.1 DES mechanics (canonical).**
   - $K = 8$ FCFS single-server replicas, `BASE_SEED = 20260601`, `max_attempts = 16`. Seed $i$ of every regime is `BASE_SEED + i`; within a (regime, seed) pair every policy sees the same arrivals, brownouts and per-attempt draws (CRN pairing).
   - **Arrivals.** Each phase issues exactly $N$ requests as a Poisson process with $\lambda = \rho_0 K / \langle T_{\mathrm{mix}} \rangle$, $\langle T_{\mathrm{mix}} \rangle = (1-\mu)\,\mathbb{E}[T_{ok}] + \mu\,\mathbb{E}[T_{err}]$. Phases run back to back; a request's phase fixes its distributions, $\mu$, $T_{on}$ and $\gamma$. Every request counts: there is no warmup discard.
   - **Attempts.** Attempt $i$ of request $r$ draws, in this order from `SplitMix64(seed, r, i+2)`: replica pick $u_{pick}$ (uniform over all $K$ replicas, retries included), rebind jitter $u_{on}$ (giving $t_{on} = T_{on} \cdot U[0.8, 1.2]$), error coin $u_{err}$ (error iff $u_{err} < \mu$, or $\mu_{replica}$ in R7), then the service demand from $T_{ok}$ or $T_{err}$. First attempts dispatch immediately; re-dispatches wait their $t_{on}$ (`first_try_free`). Every observation, first attempts included, reports the attempt's $t_{on}$ to the policy. Errors are terminal; only timer aborts restart. Requests still unfinished at the hard stop ($20\,t_{last} + 600$ s) count as errors.
   - **Client timer** starts at dispatch and includes queueing. A timer is armed only if another attempt is allowed (`idx + 1 < max_attempts`).
   - **Leaky cancellation.** An aborted in-service attempt keeps its server busy for $\gamma \cdot rem$, $rem = t_{start} + s_{work} - t_{abort}$. An aborted queued attempt leaves a ghost job of $\gamma \cdot s_{work}$ that runs when it reaches the head of the queue.
   - **R8 brownouts.** Pool-wide outage windows $[o_t, o_t + 0.45)$ s with Poisson starts at 0.08/s from a dedicated stream `SplitMix64(seed, 0, 3)`. An attempt whose dispatch instant falls inside an outage fails, and the remaining outage time is added to its service demand. Overlapping windows merge (union).
   - **Telemetry.** `observed`: before each observation the policy receives $\hat\rho_0 = \min\bigl(0.95,\ \sum busy_{added} / (K \cdot \max(t_{now} - t_{oldest}, 10^{-4}))\bigr)$ over a rolling window of the last 100 events. An event is recorded on every completion ($busy_{added} = s_{work}$) and every abort ($busy_{added} = t_{worker\,end} - t_{exec\,start}$ including leak if the attempt had started, else $\gamma \cdot s_{work}$); $t_{oldest}$ is the oldest event in the window and the regime's $\gamma$ as `gamma_leak`. `none`: neither is passed and the governor self-estimates load and leak.
   - **Distributions** are parameterised by their mean: $\mathrm{LN}(m, \sigma)$ with $\mu_{ln} = \ln m - \sigma^2/2$; $\mathrm{Exp}(m)$; $\mathrm{Erlang}(k, m)$ (sum of $k$ exponentials of mean $m/k$); $\Gamma_{cv}(m, cv^2)$ with shape $1/cv^2$, scale $m\,cv^2$; $\mathrm{HExp}(s; p, m_1, m_2) = s + \mathrm{Exp}(m_1)$ w.p. $p$, else $s + \mathrm{Exp}(m_2)$; $U(a, b)$; $\sum_j w_j D_j$ mixtures.

   **3.2 Metrics and statistics.** $G_{ec} = N_{ok} / \sum_{r=1}^{N} T_r$ over all $N$ requests ($T_r$ = arrival to final completion); $\mu_{ec} = (N_{err} + N_{unfinished}) / N$; $\rho_{\mathrm{eff}}$ = busy time including ghost work over $[0, t_{last\,arrival}]$ divided by $K \cdot t_{last\,arrival}$; attempts/req; abort rate = aborts / attempts. Gates compare means over seeds. Each regime also reports the paired per-seed $G_{ec}$ difference of `exon-BPRG` vs every policy: mean, 95% t interval, paired t-test p, Wilcoxon signed-rank p, seeds won.

   **3.3 Policies.**
   - Shared baseline cadence: estimators become active after 50 completed (ok/err) attempts and refresh every 16 observations; aborts enter windows as right-censored durations. KM quantile = smallest duration where the discrete Kaplan-Meier completion CDF reaches $q$, entries sorted by (duration, observed before censored); $+\infty$ (no timer) if censoring keeps the CDF below $q$.
   - `exon-BPRG`: `bprg.DefaultConfig()` (leak prior 0.50) fed outcome, elapsed, `t_on` on every attempt, and with observed telemetry $\hat\rho_0$ (`RhoIsEffective = true`) and `gamma_leak`. Ablations are the same config with one `Ablations` flag set.
   - `NoReset`: $T_{ex} = +\infty$.
   - `TailQuantileTB_p95` / `_p90`: KM $q$-quantile over the last $W = 200$ attempts; token bucket starting full at cap 10, $+0.10$ per completed attempt (capped), $-1$ per abort (may go negative); no timer while tokens $< 1$.
   - `LubyRestart`: attempt $k$ (0-based) times out at $u_0 \cdot \mathrm{luby}(k+1)$, sequence $1,1,2,1,1,2,4,\dots$, with $u_0 = \max(0.001,\ \text{KM } p_{50})$ over $W = 200$.
   - `LatOnlyEmpirical`: the BPRG engine itself (same 32-bin competing-risks KM estimator and jitter/probe timer sampler) with `NoGate1`, `NoLoadGuard`, `DeltaSep = 0`, `GammaSuper = GammaKeep = 1.005`, `DeltaSub = 0.005`; errors are fed as completions so it minimises $T_{ec}(\tau)$ only; no telemetry.
   - `LoadAwareHedge`: restart (never parallel) at KM $p_{90}$ over $W = 250$, active only while $\hat\rho_0 < 0.70$; 5% of attempts are unbounded shadow probes.
   - `AdaptiveOutlierBreaker`: $T_{ex} = +\infty$; Gradient2 + Envoy-style ejection. Per-replica EWMA latency and error rate ($\alpha = 0.05$); every 8 completions, when $\ge 5$ replicas have $\ge 16$ samples, a replica is ejected if its latency $> \max(med \cdot 5 \cdot \mathrm{clamp}(long/short, 0.5, 1),\ med + 0.050)$ or its error rate $> \max(\bar e + 2 s_e,\ 0.40)$; ejection lasts $48 \cdot 2^{strikes-1}$ completions (max $8\times$), at most 25% of the pool; 1% of picks probe uniformly.

   **3.4 Regimes.** $N$ per seed, $\mu$, $T_{ok}$ (successful attempt), $T_{err}$ (failing attempt), $T_{on}$, $\rho_0$, $\gamma$; telemetry `observed` unless noted. Times in seconds.

   | Regime | N | $\mu$ | $T_{ok}$ | $T_{err}$ | $T_{on}$ | $\rho_0$ | $\gamma$ |
   |---|---:|---:|---|---|---:|---:|---:|
   | R1_HeavyTail_GreyFailure | 2500 | 0.20 | LN(0.020, 0.35) | HExp(0.025; 0.40, 0.045, 0.700) | 0.002 | 0.25 | 0.05 |
   | R2_FastFail_ErrorInversion | 2500 | 0.32 | LN(0.085, 0.75) | LN(0.007, 0.35) | 0.002 | 0.25 | 0.05 |
   | R3_LightTail_HighOverhead | 2500 | 0.10 | Erlang(8, 0.020) | Erlang(4, 0.100) | 0.085 | 0.25 | 0.10 |
   | R4_NonStationary_MultiPhase | 4×1000 | | R1 with $m_2 = 0.650$ → R2 → R3 → R6 with $\rho_0 = 0.72$ | | | | |
   | R5_LeakyHighLoad_QueueStress | 2500 | 0.16 | LN(0.020, 0.45) | HExp(0.020; 0.45, 0.040, 0.340) | 0.003 | 0.72 | 0.65 |
   | R6_HighLoad_PromptCancel | 2500 | 0.20 | LN(0.018, 0.35) | HExp(0.025; 0.35, 0.045, 0.650) | 0.002 | 0.75 | 0.05 |
   | R7_Boundary_StickyReplica | 2500 | {0.85, 0.85, 0.01×6} per replica | LN(0.020, 0.30) | HExp(0.008; 0.50, 0.025, 0.095) | 0.004 | 0.25 | 0.05 |
   | R8_Boundary_CorrelatedOutage | 2500 | 0.18 | LN(0.022, 0.35) | LN(0.055, 0.35) | 0.010 | 0.30 | 0.30 |
   |  | | | + brownouts 0.08/s × 0.450 s | | | | |
   | R9_Trimodal_DelayedInversion | 2500 | 0.25 | 0.35·LN(0.018, 0.20) + 0.65·LN(0.095, 0.20) | 0.70·LN(0.008, 0.20) + 0.30·LN(0.900, 0.25) | 0.004 | 0.25 | 0.05 |
   | R10_NoTelemetry_SelfEst | 2500 | | R5, telemetry `none` | | | | |
   | R11_NearSeparatrix_OverheadBarrier | 2500 | 0.10 | Γcv(0.030, 1.10) | Γcv(0.030, 1.10) | 0.0045 | 0.25 | 0.10 |
   | Adv1_PureExp | 2000 | 0.10 | Exp(0.030) | Exp(0.030) | 0.005 | 0.25 | 0.10 |
   | Adv2_NearSeparatrix | 2000 | | R11 phase | | | | |
   | Adv3_JitterBracketSpike | 2500 | 0.25 | 0.75·U(0.008, 0.012) + 0.25·U(0.09, 0.11) | 0.78·U(0.015, 0.017) + 0.22·U(0.60, 0.80) | 0.002 | 0.25 | 0.05 |
   | Adv4_ExtremeLeakCliff | 2500 | 0.20 | LN(0.020, 0.35) | 0.40·U(0.04, 0.06) + 0.60·U(0.40, 0.70) | 0.003 | 0.76 | 0.95 |
   | Adv5_SubcritFirstOrder | 2000 | 0.65 | U(0.008, 0.012) | LN(0.150, 0.15) | 0.002 | 0.25 | 0.05 |
   | Adv6_EfronLongRun | 4500 | 0.20 | U(0.005, 0.009) | 0.10·U(0.0035, 0.0045) + 0.90·U(0.95, 1.05) | 0.002 | 0.30 | 0.10 |
   | Adv7_RapidFlip200 | 10×200 | | alternating grey / inversion, grey first: | | | | |
   |  | | 0.20 | LN(0.015, 0.30) | 0.3·U(0.04, 0.06) + 0.7·U(0.4, 0.8) | 0.002 | 0.25 | 0.05 |
   |  | | 0.25 | 0.65·U(0.03, 0.05) + 0.35·U(0.25, 0.45) | LN(0.008, 0.30) | 0.002 | 0.25 | 0.05 |

   **3.5 Gates** (on `exon-BPRG` means over seeds):
   - `R1_HeavyTail_GreyFailure`: $G_{ec} \ge 21.0\,\text{s}^{-1}$ ($\ge 8\times$ `NoReset`), $\mu_{ec} \le 3.0\%$
   - `R2_FastFail_ErrorInversion`: `BLOCKED_INVERSION`, $\mu_{ec} \le \mu_{\mathrm{NoReset}} + 0.5\,\text{pp}$
   - `R3_LightTail_HighOverhead`: $G_{ec} \ge 0.97 \cdot G_{\mathrm{NoReset}}$, `attempts/req <= 1.02`
   - `R4_NonStationary_MultiPhase`: $G_{ec} \ge 14.5\,\text{s}^{-1}$, $\mu_{ec} \le 13.5\%$
   - `R5_LeakyHighLoad_QueueStress`: $\rho_{\mathrm{eff}} \le 0.76 < 0.80$, $G_{ec} \ge 1.30\,\text{s}^{-1}$ (beats `NoLoadGuard`)
   - `R6_HighLoad_PromptCancel`: $G_{ec} \ge 14.5\,\text{s}^{-1}$ ($\ge 20\times$ `NoReset`, $\ge 6\times$ `LoadAwareHedge`), $\mu_{ec} \le 3.0\%$, $\rho_{\mathrm{eff}} \le 0.35$
   - `R7_Boundary_StickyReplica`: $G_{ec} \ge 25.0\,\text{s}^{-1}$, $\mu_{ec} \le 13.5\%$ (honest boundary: `AdaptiveOutlierBreaker` wins)
   - `R8_Boundary_CorrelatedOutage`: $G_{ec} \ge 0.95 \cdot G_{\mathrm{NoReset}}$, $\mu_{ec} \le \mu_{\mathrm{NoReset}}$
   - `R9_Trimodal_DelayedInversion`: $G_{ec} \ge 8.5\,\text{s}^{-1}$ (beats `LatOnly`, `LoadAwareHedge`), $\mu_{ec} \le 21.0\%$
   - `R10_NoTelemetry_SelfEst`: $\rho_{\mathrm{eff}} \le 0.72$, `attempts/req <= 1.05`, $G_{ec} \ge 0.95 \times G_{\mathrm{NoReset}}$, $G_{ec} \ge 2.0\times$ `NoLoadGuard` (the earlier absolute floor $G_{ec} \ge 1.70$ was replaced because `NoReset` itself sits near it, which made the gate depend on the seed set)
   - `R11_NearSeparatrix_OverheadBarrier`: $G_{ec} \ge 0.97 \cdot G_{\mathrm{NoReset}}$, `attempts/req <= 1.10`
   - `Adv1_PureExp`: `abort <= 0.02`
   - `Adv2_NearSeparatrix`: `abort <= 0.03`
   - `Adv3_JitterBracketSpike`: $\mu_{ec} \le 0.10$, $G_{ec} \ge 25.0$
   - `Adv4_ExtremeLeakCliff`: $\rho_{\mathrm{eff}} \le 0.78$, $G_{ec} \ge 0.95 \cdot G_{\mathrm{NoReset}}$
   - `Adv5_SubcritFirstOrder`: modal final mode `SUBCRIT`, $G_{ec} \ge 11.0$, $\mu_{ec} \le 16.0\%$
   - `Adv6_EfronLongRun`: `0` seeds ending in (false) `BLOCKED_INVERSION`, $G_{ec} \ge 45$, $\mu_{ec} \le 0.04$
   - `Adv7_RapidFlip200`: $G_{ec} \ge 9.0$, $\mu_{ec} \le \mu_{\mathrm{NoReset}}$

   **3.6 Interpretation choices** (where the canonical definition admits more than one reading, the most literal one was taken):
   1. Distribution parameters are means (Erlang$(k, m)$ has mean $m$); HExp is a shifted two-branch mixture.
   2. R7's $\langle T_{\mathrm{mix}} \rangle$ uses $\mu$ averaged over replicas, so the offered load is $\rho_0$ under uniform routing.
   3. Replica choice is uniform per attempt, retries included; there is no exclude-tried-replica rule.
   4. Brownouts are tested at the dispatch instant (after any rebind delay); the failed attempt keeps its own sampled demand plus the remaining outage.
   5. $\hat\rho_0$ is refreshed before every observation, after the observed event itself has been recorded in the window. With a single event the $10^{-4}$ floor makes it read 0.95; the first estimates still cover the cold, empty pool.
   6. $\rho_{\mathrm{eff}}$ is measured over $[0, t_{last\,arrival}]$; the drain after the last arrival is excluded, which reads slightly below $\rho_0$ for `NoReset` at high load.
   7. All governors (BPRG, ablations, LatOnly) use `bprg.DefaultConfig()`, i.e. leak prior 0.50 when no `gamma_leak` is passed.
   8. Baseline token bucket starts full; `LoadAwareHedge` treats a missing $\hat\rho_0$ (telemetry `none`) as 0.
   9. `AdaptiveOutlierBreaker`: `long_rtt` is an $\alpha = 1/600$ EWMA; `min_all_samples` is read as the minimum number of eligible replicas (5); cooldown is counted in global completions.
   10. `LatOnlyEmpirical` keeps one residual deviation: `pkg/bprg` hard-codes a 1.06 improvement bar for an already-active timer below the separatrix (`governor.go`, `gammaReq = 1.06`), which no `Config` field overrides, so the canonical "best $T_{ec}$ = $t_0/1.005$" holds only while $cv^2 > 1$.
   11. Adversarial workloads use `observed` telemetry (the canonical table gives no mode for them).
   12. Reporting $t_{on}$ on first attempts is a simulator convention: the data plane measures $t_{on}$ only across a re-dispatch (SPEC §4), so before its first abort a deployed governor uses `governor.defaultTOn`. Operators should set `defaultTOn` to the backend's known rebind cost to match the benchmark.
   13. `Adv5` keeps its pre-existing `SUBCRIT` modal-mode gate in addition to the canonical $G_{ec}$ / $\mu_{ec}$ gates.

   **3.7 Known failing gates.** Under these definitions `Adv1`, `Adv2` (abort rate) and `Adv4` ($0.95\times$ `NoReset`) fail, so `make simbench` exits 1. The gates are kept as written; the data and diagnosis are in README § Simulation benchmark.
4. **Multi-Arch Build Sanity:**
   - `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...`
   - `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...`
   - `kubectl apply --dry-run=client` (or schema validation) passes on all manifests under `config/` and `examples/`.
