# `exon` — Cleanroom Engineering Specification

**Spec Version:** `EXON-1.0` (core algorithm `BPRG-1.0`)  
**Go Module:** `github.com/mordor-forge/exon`  
**Kubernetes API Group:** `exon.mordor-forge.io/v1alpha1`  
**GatewayClass Controller Name:** `exon.mordor-forge.io/gateway-controller`  
**License Target:** Dual MIT OR Apache-2.0 (added by repository owner in final publishing pass)

---

## 1. Purpose, Scope, & Non-Goals

`exon` is a lightweight, single-binary, pure-Go **Kubernetes Gateway API L7 reverse proxy and policy controller** powered by the **Bio-Proofreading Renewal Governor (`BPRG`)** — an $O(1)$-memory (~2 KB/route), amortized-$O(1)$-time online algorithm for **cancellation-based adaptive execution resetting and overload-safe retry governance**. Like cellular *exons* (the clean coding sequences retained after stalled/junk introns are spliced out), `exon` excises heavy-tailed stalls while preserving clean responses.

### 1.1 What `exon` Replaces
Standard Kubernetes L7 gateways and reverse proxies (NGINX Ingress, Traefik `Retry`/`Timeout` Middleware, Envoy Gateway `BackendTrafficPolicy`, Caddy `reverse_proxy`) rely on **static hardcoded timeouts and blind retry counts**. Under real production workloads, static timers fail in three ways:
1. **Too loose:** grey-failure stalls and stragglers hang callers for tens of seconds.
2. **Too tight:** aggressive timeouts abort slow-but-healthy requests, amplify errors under fast-fail inversion, or trigger retry storms on leaky/congested backends.
3. **Parallel hedging ($2\times$ in-flight):** doubles compute/token spend on expensive LLM inference or RPC pools.

`exon` replaces static L7 timeout/retry policies with a mathematically proven, self-tuning controller that:
- Keeps **concurrency $= 1$ per logical request** (preemptive abort-and-restart, zero $2\times$ parallel hedging overhead);
- Automatically **blocks resetting under fast-fail error inversion** (Gate 1);
- Activates resetting **only when dwell-time dispersion beats teardown/rebind overhead** ($CV_{\mathrm{mix}}^2 > 1 + 2\langle T_{\mathrm{on}}\rangle/\langle T_{\mathrm{mix}}\rangle$, Gate 2) or clears a strict finite-jump threshold;
- Enforces an **M/G/1 P-Delta overload gate** ($\hat{\rho}_{\mathrm{eff}} \le \rho_{\mathrm{crit}} = 0.80 \implies \text{DAF} \le 5$), distinguishing **prompt cancellation** (which frees backend/GPU capacity and wins even at 75% offered load) from **leaky cancellation** (where lingering work would cause a retry storm);
- Watches Kubernetes `EndpointSlice` directly so aborted attempts cancel upstream HTTP/2 streams (`RST_STREAM`) / TCP connections and immediately re-dispatch to a **different** backend pod (`excludePreviousEndpoint`).

### 1.2 Explicit Non-Goals (Strict Boundaries)
- **Not an L4 load balancer:** Does not replace `kube-proxy`, MetalLB, IPVS, or WireGuard/Tailscale tunnels. `BPRG` requires L7 request boundaries, status classification, and active cancellation.
- **Not a sidecar service mesh:** No `iptables` hijacking, no Envoy/xDS dependency, no cluster-wide pod injection required.
- **Never speculatively resets non-idempotent mutations:** Requests outside the explicit idempotency allowlist (`GET`/`HEAD`/`OPTIONS`, configured `Idempotency-Key` header, or explicit route opt-in) execute strictly once with zero speculative abort-and-restart.

### 1.3 Scientific Foundations
`pkg/bprg` implements the verified cross-domain isomorphism between non-Markovian kinetic proofreading with stall fluctuations (Biswas & Mahadevan, `arXiv:2606.12795v2`, 2026; Ravasio et al., *Science* **391**(6787):818–824, 2026), overhead-aware stochastic resetting (Pal & Reuveni, *PRL* 2017; Belan, *PRL* 2018), Kaplan–Meier survival timeout estimation (Dean & Barroso, *CACM* 2013; Primorac et al., *USENIX NSDI* 2021), and M/G/1 P-Delta queue stability.

---

## 2. Exact Mathematical Model & Core Algorithm (`pkg/bprg`)

`pkg/bprg` MUST have **zero external dependencies** (Go standard library only), zero wall-clock calls (`time.Now`), and zero global mutable state. All equations below operate in IEEE-754 `float64` seconds (`s`), rates (`1/s`), and dimensionless ratios (`1`).

### 2.1 Mathematical Invariants
Every implementation of `pkg/bprg` MUST satisfy all 8 invariants (verified by property tests in `ACCEPTANCE_TESTS.md`):
1. **Separatrix Equivalence (Eq. 9 $\iff$ Eq. S20):**
   $$\mu \langle T_s\rangle^2 \Delta_{\mathrm{eq9}} = \langle T_{\mathrm{mix}}\rangle^2 \Delta_{\mathrm{sep}} = \bigl(\mu\langle T_s^2\rangle + (1-\mu)\langle T_f^2\rangle\bigr) - 2\langle T_{\mathrm{mix}}\rangle\bigl(\langle T_{\mathrm{on}}\rangle + \langle T_{\mathrm{mix}}\rangle\bigr),$$
   where $\Delta_{\mathrm{sep}} = CV_{\mathrm{mix}}^2 - (1 + 2\langle T_{\mathrm{on}}\rangle / \langle T_{\mathrm{mix}}\rangle)$ and $\Delta_{\mathrm{sep}} > 0 \iff \Delta_{\mathrm{eq9}} > 0$.
2. **Strong-Stall Sub-Unity Variance Law:** As $\langle T_f\rangle, \langle T_{\mathrm{on}}\rangle \to 0$, $CV_{\mathrm{mix}}^2 = (CV_s^2 + 1 - \mu)/\mu > 1 \iff CV_s^2 > 2\mu - 1$.
3. **Universal Arbitrary-Timer Error Guard:** $\mu_{ec} = \frac{\mu S_s}{\mu S_s + (1-\mu)S_f}$ satisfies $S_s \le S_f \implies \mu_{ec} \le \mu$, $S_s < S_f \implies \mu_{ec} < \mu$, and $S_f < S_s \implies \mu_{ec} > \mu$.
4. **Clean-Goodput Exact $P_{\mathrm{fin}}$ Cancellation & Joint Dominance:**
   $$G_{ec} = \frac{1-\mu_{ec}}{\langle T_{ec}\rangle} = \frac{(1-\mu)S_f}{N_{\mathrm{num}}},$$
   where $N_{\mathrm{num}} = (1-P_{\mathrm{fin}})\langle T_{\mathrm{on}}\rangle + \mu E_s + (1-\mu)E_f$ (`FirstTryFree=true`) or $\langle T_{\mathrm{on}}\rangle + \mu E_s + (1-\mu)E_f$ (`false`). Whenever $S_s < S_f$ and $\langle T_{ec}\rangle < \langle T_0\rangle$, both $\mu_{ec} < \mu$ and $G_{ec} > G_0$ hold strictly.
5. **Finite-Rate Hyper-Exponential Dominance:** For $T_f \sim \mathrm{Exp}(k_f)$, $T_s \sim w_1\mathrm{Exp}(k_{s1}) + (1-w_1)\mathrm{Exp}(k_{s2})$ with $0 < k_{s2} < k_{s1} \le k_f$, $S_s(k_{ex}) < S_f(k_{ex})$ and $\mu_{ec}(k_{ex}) < \mu$ for all $k_{ex} > 0$. Canonical witness ($\mu=3/5, T_{\mathrm{on}}=1/100, k_f=10, w_1=9/10, k_{s1}=10, k_{s2}=1/10, k_{ex}=1/2$, `FirstTryFree=false`): $\mu_{ec} = 1101/1901 < 3/5$, $\langle T_{ec}\rangle = 419/1901 < 704/1000$.
6. **P-Delta Pole Margin:** $\rho_{\mathrm{eff}} \in [0, 4/5] \implies 1 - \rho_{\mathrm{eff}} \ge 1/5$ and $1 \le \text{DAF}(\rho_{\mathrm{eff}}) = 1/(1-\rho_{\mathrm{eff}}) \le 5$.
7. **Load-Coupled Work Contraction & Closed-Loop Guard:** Prompt cancellation ($A_{\mathrm{work}} \le 1$) lowers $\rho_{\mathrm{eff}} \le \rho_0$ and $\text{DAF}(\rho_{\mathrm{eff}}) \le \text{DAF}(\rho_0)$; whenever `!Ablations.NoLoadGuard` and `ActiveTau` is finite, `PredRhoEff <= Config.RhoCrit`.
8. **Grace-Shifted Excess-Life Non-Inversion:** For candidate cutoff $b_j$ with accuracy checking active, enforce $R_s^{(1)}(b_j) \ge R_f^{(1)}(b_j)$ where $R_Z^{(1)}(b_j) = \sum_{i=j+1}^{B-1} p_{Z,\mathrm{norm}}[i](m_i - b_j)$.

### 2.2 `Config` Fields, Exact Defaults, & Validation

| Field | Go Type | Default | Valid Domain |
| :--- | :--- | :---: | :--- |
| `NBins` | `int` | `32` | `4 <= NBins <= 256` |
| `TMin` | `float64` | `0.001` | `> 0`, finite |
| `Growth` | `float64` | `1.35` | `> 1`, finite |
| `Alpha` | `float64` | `0.01` | `(0, 1)`, finite |
| `Beta` | `float64` | `0.05` | `(0, 1)`, finite |
| `NWarmup` | `uint64` | `50` | `>= 1` |
| `UpdateEvery` | `uint64` | `16` | `>= 1` |
| `MuMin` | `float64` | `0.01` | `[0, 1)`, finite |
| `DeltaInv` | `float64` | `0.05` | `>= 0`, finite |
| `DeltaSep` | `float64` | `0.15` | `>= 0`, finite |
| `DeltaSub` | `float64` | `0.12` | `>= 0`, finite |
| `GammaSuper` | `float64` | `1.05` | `>= 1`, finite |
| `GammaKeep` | `float64` | `1.02` | `>= 1`, finite |
| `PFinMin` | `float64` | `0.25` | `(0, 1]`, finite |
| `RhoCrit` | `float64` | `0.80` | `(0.06, 0.95]`, finite |
| `EpsilonP` | `float64` | `0.08` | `[0, 1]`, finite |
| `EpsilonFull` | `float64` | `0.004` | `[0, 1]`, `EpsilonP + EpsilonFull <= 1` |
| `JitterLow` | `float64` | `0.9` | `(0, 1]`, finite |
| `JitterHigh` | `float64` | `1.1` | `>= JitterLow`, finite |
| `TMax` | `float64` | `30.0` | `>= TMin`, finite |
| `DeepProbeMinSpan` | `float64` | `2.0` | `>= 0`, finite |
| `DeepProbeMult` | `float64` | `150.0` | `>= 1`, finite |
| `MaxAttempts` | `int` | `16` | `>= 1` |
| `FirstTryFree` | `bool` | `true` | `true` \| `false` |
| `DefaultTOn` | `float64` | `0.002` | `>= 0`, finite |
| `DefaultLeakPrior` | `float64` | `0.50` | `[0, 1]`, finite |
| `Eps` | `float64` | `1e-12` | `(0, 1e-3]`, finite |
| `Ablations` | `AblationFlags` | all `false` | `{NoGate1, NoOverheadTerm, PureExp, NoLoadGuard}` |

`Config.Validate()` MUST reject any `NaN`/`Inf`, any out-of-range field, `TMax < TMin`, or `TMin * math.Pow(Growth, float64(NBins-1)) > math.MaxFloat64/4.0`.

### 2.3 Discretization & Shared `BinTables`
For $B = \text{NBins}$:
1. Edges $b_j = t_{\min} \cdot g^j$ ($j = 0, \dots, B-1$); midpoints $m_0 = b_0 / 2$, $m_j = (b_{j-1} + b_j)/2$ ($j \ge 1$), $m_{2,j} = m_j^2$.
2. `BinIndex(d)`: for clamped $d \ge 0$, if $d \le b_0$ return `0`; else return `min(B-1, sort.Search(B, func(j int) bool { return edges[j] >= d }))` (placing $d \in (b_{j-1}, b_j]$ into bin $j$).
3. Precomputed $(B \times B)$ matrices for candidate cutoff $\tau = b_j$ at midpoint $m = m_i$:
   Let $w_{\mathrm{jit}} = \max(0, 1 - \epsilon_p - \epsilon_{\mathrm{full}})$, $\text{lo} = \text{JitterLow}\cdot\tau$, $\text{hi} = \text{JitterHigh}\cdot\tau$, $W = \max(\text{hi} - \text{lo}, \epsilon)$, $\tau_\epsilon = \max(\tau, \epsilon)$, $m_c = \min(m, t_{\max})$, $u_{\mathrm{hi}} = \min(t_{\max}, \max(\text{DeepProbeMult}\cdot\tau, \text{DeepProbeMinSpan}))$:
   - Jitter branch $\mathrm{Uniform}[\text{lo}, \text{hi}]$:
     $$p_{\mathrm{jit}} = \begin{cases} 1 & m \le \text{lo} \\ (\text{hi}-m)/W & \text{lo} < m \le \text{hi} \\ 0 & m > \text{hi} \end{cases}, \quad e_{\mathrm{jit}} = \begin{cases} m & m \le \text{lo} \\ m - (m-\text{lo})^2/(2W) & \text{lo} < m \le \text{hi} \\ (\text{lo}+\text{hi})/2 & m > \text{hi} \end{cases}.$$
   - Grace-shifted exponential branch $\min(t_{\max}, \tau + \mathrm{Exp}(\text{rate}=1/\tau))$:
     $$p_{\exp} = \begin{cases} 1 & m \le \tau \\ e^{-\max(0, m-\tau)/\tau_\epsilon} & \tau < m \le t_{\max} \\ 0 & m > t_{\max} \end{cases}, \quad e_{\exp} = \begin{cases} m & m \le \tau \\ \tau + \tau\bigl(1 - e^{-\max(0, m_c-\tau)/\tau_\epsilon}\bigr) & m > \tau \end{cases}.$$
   - Deep-tail probe branch $\mathrm{Uniform}[\tau, u_{\mathrm{hi}}]$:
     If $u_{\mathrm{hi}} > \tau + \epsilon$ ($u_W = \max(u_{\mathrm{hi}}-\tau, \epsilon)$):
     $$p_{\mathrm{full}} = \begin{cases} 1 & m \le \tau \\ (u_{\mathrm{hi}}-m)/u_W & \tau < m \le u_{\mathrm{hi}} \\ 0 & m > u_{\mathrm{hi}} \end{cases}, \quad e_{\mathrm{full}} = \begin{cases} m & m \le \tau \\ m - (m-\tau)^2/(2u_W) & \tau < m \le u_{\mathrm{hi}} \\ (\tau+u_{\mathrm{hi}})/2 & m > u_{\mathrm{hi}} \end{cases};$$
     else $p_{\mathrm{full}} = \mathbf{1}[m \le \tau]$, $e_{\mathrm{full}} = \min(m, \tau)$.
   - Combined matrices:
     $$\texttt{probePGt}[j][i] = w_{\mathrm{jit}}p_{\mathrm{jit}} + \epsilon_p p_{\exp} + \epsilon_{\mathrm{full}}p_{\mathrm{full}}, \quad \texttt{probeEVec}[j][i] = w_{\mathrm{jit}}e_{\mathrm{jit}} + \epsilon_p e_{\exp} + \epsilon_{\mathrm{full}}e_{\mathrm{full}}.$$
   - Pure-exponential ablation matrices:
     $$\texttt{expSurv}[j][i] = e^{-m_i/b_j}, \quad \texttt{expE}[j][i] = (1 - e^{-m_i/b_j})\,b_j.$$

### 2.4 State Initialization, Lazy Decay, & Exact `Observe()` Order
Initial state: `okMass`, `errMass`, `abortMass` all `0.0`; `massScale = 1.0`; `tailOkMem = 0.0`, `tailErrMem = 0.0`; `events = 0`; `mode = ModeInit`; `activeTau = +Inf`; `activeKProbe = 0.0`; `tOnEst = cfg.DefaultTOn`, `tOnSeen = false`; `rhoEst = 0.0`, `rhoObsEWMA = 0.0`, `rhoIsEffSeen = false`; `leakEst = cfg.DefaultLeakPrior`; `hasOkFast = false`, `hasOkFloor = false`, `hasFloorAtLowReset = false`, `hasPrevOkAtLowReset = false`; fixed `[24]float64` `okBlock` with `okBlockLen = 0`; `abortRateEWMA = 0.0`; `currAWorkEst = 1.0`, `laggedAWorkEst = 1.0`; diagnostic `pred*` zeroed (`predAWork = 1.0`).

`flushDecay()`: if `massScale != 1.0`, multiply all `okMass`, `errMass`, `abortMass`, `tailOkMem`, `tailErrMem` by `massScale`, then set `massScale = 1.0`.

`Observe(obs Observation) error` executes in **exact order**:
1. **Validate duration:** If `math.IsNaN(obs.DurationSecs) || math.IsInf(obs.DurationSecs, 0)`, return `ErrNonFiniteDuration` with zero state mutation. Clamp `d = max(0.0, obs.DurationSecs)`.
2. **Lazy decay & bin update:**
   - `massScale *= (1.0 - cfg.Alpha)`; if `massScale < 1e-100`, call `flushDecay()`.
   - `invScale = 1.0 / massScale`, `idx = tables.BinIndex(d)`.
   - `farThresh = 0.0`; if `!math.IsInf(activeTau, 0)` { `farThresh = max(3.0*activeTau, 0.1)` }.
   - `OutcomeOk`: `okMass[idx] += invScale`; if `math.IsInf(activeTau, 0) || d > farThresh` { `tailOkMem += invScale` }.
   - `OutcomeErr`: `errMass[idx] += invScale`; if `math.IsInf(activeTau, 0) || d > farThresh` { `tailErrMem += invScale` }.
   - `OutcomeAbort`: `abortMass[idx] += invScale`.
3. **Rebind overhead EWMA (`tOnEst`):** If `obs.HasTOn && isFinite(obs.TOnSecs) && obs.TOnSecs >= 0`: if `!tOnSeen` set `tOnEst = obs.TOnSecs; tOnSeen = true`, else `tOnEst = (1-cfg.Beta)*tOnEst + cfg.Beta*obs.TOnSecs`.
4. **Effective rate & abort-rate EWMA (pre-increment `events`):**
   - `effBeta = max(cfg.Beta, 1.0/(float64(events)+1.0))`
   - `isAbort = 1.0` if `OutcomeAbort` else `0.0`
   - `abortRateEWMA = (1-effBeta)*abortRateEWMA + effBeta*isAbort`
5. **Idle-floor & healthy-duration self-estimator (when `OutcomeOk`):**
   - If `!hasOkFast`: `okFastEWMA = d; hasOkFast = true; okFloorEWMA = d; hasOkFloor = true`.
   - Else: `okFastEWMA = 0.92*okFastEWMA + 0.08*min(d, 4.0*okFastEWMA)`.
   - Append `d` to `okBlock[okBlockLen]; okBlockLen++`.
   - If `okBlockLen < 24`: if `d < okFloorEWMA` { `okFloorEWMA = 0.5*okFloorEWMA + 0.5*d` }.
   - Else (`okBlockLen == 24`): sort a stack copy of `okBlock` ascending, let `p20 = sorted[4]`, set `okBlockLen = 0`; if `p20 < okFloorEWMA` { `okFloorEWMA = 0.70*okFloorEWMA + 0.30*p20` } else { `okFloorEWMA = 0.90*okFloorEWMA + 0.10*p20` }.
   - If `abortRateEWMA < 0.02`: `prevOkAtLowReset = okFastEWMA; hasPrevOkAtLowReset = true; floorAtLowReset = okFloorEWMA; hasFloorAtLowReset = true`.
6. **Lagged work-amplification tracker:** `laggedAWorkEst = 0.98*laggedAWorkEst + 0.02*currAWorkEst`.
7. **Base utilization $\hat{\rho}_0$ (`rhoEst`):**
   - If `obs.HasRho0 && isFinite(obs.Rho0)`:
     `rRaw = clamp(obs.Rho0, 0.0, 0.95)`.
     - If `obs.RhoIsEffective`: `rhoIsEffSeen = true`; `rhoObsEWMA = (1-effBeta)*rhoObsEWMA + effBeta*rRaw`; `rhoEst = min(0.95, rhoObsEWMA/max(laggedAWorkEst, 0.25))`.
     - Else: `rhoIsEffSeen = false`; `rate = effBeta` if `rRaw >= rhoEst` else `min(effBeta, 0.02)`; `rhoEst = (1-rate)*rhoEst + rate*rRaw`.
   - Else (telemetry-free self-estimator):
     `rhoIsEffSeen = false`. If `hasOkFast && hasOkFloor && okFloorEWMA > cfg.Eps`:
     `ratio = max(1.0, okFastEWMA/okFloorEWMA)`; `effRatio = max(1.0, ratio/1.25)`;
     `rhoCurr = min(0.88, max(0.0, 1.0 - 1.0/effRatio))`;
     `rho0Est = min(0.95, rhoCurr/max(laggedAWorkEst, 0.35))`;
     `rate = max(effBeta, 0.12)` if `rho0Est >= rhoEst` else `min(effBeta, 0.015)`;
     `rhoEst = (1-rate)*rhoEst + rate*rho0Est`.
8. **Leakage fraction $\hat{\gamma}_{\mathrm{leak}}$ (`leakEst`):**
   - If `obs.HasGammaLeak && isFinite(obs.GammaLeak)`:
     `leakEst = (1-effBeta)*leakEst + effBeta*clamp(obs.GammaLeak, 0.0, 1.0)`.
   - Else if `obs.HasWRemObs && isFinite(obs.WRemObsSecs) && obs.Outcome == OutcomeAbort && tMixHat > cfg.Eps`:
     `gObs = clamp(obs.WRemObsSecs/max(tMixHat-d, cfg.Eps), 0.0, 1.0)`;
     `leakEst = (1-effBeta)*leakEst + effBeta*gObs`.
   - Else (telemetry-free leak fallback):
     If `abortRateEWMA > 0.04 && hasOkFast`:
     - If `math.IsInf(activeTau, 0) && hasPrevOkAtLowReset && prevOkAtLowReset > cfg.Eps`:
       `inf = okFastEWMA / prevOkAtLowReset`;
       if `inf > 1.18`: `leakEst = 0.92*leakEst + 0.08*min(0.95, max(cfg.DefaultLeakPrior, (inf-1.0)*1.2))`
       else if `inf < 1.02 && rhoEst < 0.50`: `leakEst = 0.98*leakEst + 0.02*0.15`.
     - Else if `hasOkFloor && hasFloorAtLowReset && floorAtLowReset > cfg.Eps`:
       `finf = okFloorEWMA / floorAtLowReset`;
       if `finf > 1.20`: `leakEst = 0.92*leakEst + 0.08*min(0.95, max(cfg.DefaultLeakPrior, (finf-1.0)*1.2))`
       else if `finf < 1.02 && rhoEst < 0.40`: `leakEst = 0.98*leakEst + 0.02*0.15`.
9. **Counter & periodic recompute:** `events++`; if `events >= cfg.NWarmup && events%cfg.UpdateEvery == 0` call `recompute()`.

### 2.5 Exact `recompute()` Specification
1. **Competing-Risks Kaplan–Meier + Anti-Collapse Efron Completion:**
   - Call `flushDecay()`. Compute $C_j = \text{ok}[j] + \text{err}[j] + \text{abort}[j]$, backward $N_j = \sum_{m=j}^{B-1} C_m$, `okTot`, `errTot`. If `okTot + errTot <= eps`: disable (`activeTau=+Inf, activeKProbe=0, mode=ModeDisabledSeparatrix, currAWorkEst=1.0`, return early).
   - Forward pass ($S = 1.0$, `lastActive = -1`): for $j=0\dots B-1$, break if $N_j \le \epsilon$; if $C_j > \epsilon$ set `lastActive = j`; $p_f[j] = S\cdot\text{ok}[j]/N_j$, $p_s[j] = S\cdot\text{err}[j]/N_j$, $S \leftarrow S\cdot\max(0, 1 - (\text{ok}[j]+\text{err}[j])/N_j)$.
   - Upper-tail Efron completion: if $S > \epsilon$ and `lastActive >= 0`:
     `minIdx = max(0, lastActive-6)`; if `!math.IsInf(activeTau, 0)` { `minIdx = max(minIdx, tables.BinIndex(activeTau)+1)` }.
     Scan $j$ descending from `lastActive` down to `minIdx`, accumulating `(ok[j], err[j])` from up to `4` bins where `ok[j]+err[j] > eps`.
     `okShare`: if `okTail+errTail > eps` use `okTail/(okTail+errTail)`; else if `tailOkMem+tailErrMem > eps` use `tailOkMem/(tailOkMem+tailErrMem)`; else `okTot/(okTot+errTot)`.
     Add $S\cdot\text{okShare}$ to $p_f[\text{lastActive}]$ and $S\cdot(1-\text{okShare})$ to $p_s[\text{lastActive}]$.
   - Sum $w_f, w_s$; if $w_f \le \epsilon$, disable identically to above. Normalize `wfFrac = w_f/(w_f+w_s)`, `wsFrac = w_s/(w_f+w_s)`, `muHat = wsFrac`, `pFNorm = p_f/w_f`, `hasErr = w_s > eps`, `pSNorm = p_s/w_s` (or zeros), $\widehat{T}_f$, $\widehat{T}_s$ (`= T_f` when `!hasErr`), $p_{\mathrm{mix}}$, $\widehat{T}_{\mathrm{mix}}$, $\widehat{T}_{\mathrm{mix}}^2$, $\widehat{CV}_{\mathrm{mix}}^2 = \max(0, (\widehat{T}_{\mathrm{mix}}^2 - \widehat{T}_{\mathrm{mix}}^2)/\max(\widehat{T}_{\mathrm{mix}}^2, \epsilon))$.
2. **Same-Snapshot Deconvolution & Baseline:**
   - If `cfg.Ablations.NoLoadGuard`: `rho0 = 0.0`.
   - Else if `rhoIsEffSeen && !math.IsInf(activeTau, 0)`: evaluate $(S_{f,a}, S_{s,a}, E_{f,a}, E_{s,a})$ at `jAct = tables.BinIndex(activeTau)` using `probePGt[jAct]` / `probeEVec[jAct]` (when `EpsilonP > 0 || EpsilonFull > 0`, else deterministic prefix sums up to `jAct` with `activeTau * max(0, 1 - S_a)`). If $P_{\mathrm{fin},a} = w_{f,\mathrm{frac}} S_{f,a} + w_{s,\mathrm{frac}} S_{s,a} \ge p_{\mathrm{fin},\min}$, compute $w_a$ with `leakA = clamp(leakEst, 0, 1)` and `rho0 = min(0.95, rhoObsEWMA/max(w_a, 0.35))`; else `rho0 = clamp(rhoEst, 0, 0.95)`.
   - Else: `rho0 = clamp(rhoEst, 0, 0.95)`.
   - Hysteresis cap against **previous** `mode`: `rhoEffCap = cfg.RhoCrit - 0.06` if `mode == ModeBlockedOverload` else `cfg.RhoCrit`.
   - Baseline: `daf0 = 1.0` if `NoLoadGuard` else `1.0/max(1.0-rho0, 0.01)`; `t0Base = tMixHat` (`FirstTryFree`) else `tOnEst + tMixHat`; `t0q = t0Base * daf0`; `g0q = (1-muHat)/max(t0q, eps)`. Default `pred*` to baseline (`predAWork = 1.0`).
3. **Gate 1 (Accuracy Direction Guard):**
   Let `nErrEff = sum(errMass)`. If `!NoGate1 && muHat > cfg.MuMin && nErrEff >= 3.0 && tSHat <= (1.0+cfg.DeltaInv)*tFHat`:
   set `activeTau = +Inf, activeKProbe = 0, mode = ModeBlockedInversion, currAWorkEst = 1.0` and **return early** (leaving prior `deltaSep` unchanged).
4. **Gate 2 (Separatrix & Schmitt-Trigger Hysteresis):**
   - `overhead = 0.0` if `NoOverheadTerm` else `2.0*(tOnEst/max(tMixHat, eps))`.
   - `deltaSep = cvMix2Hat - (1.0 + overhead)`; `hyst = 0.0` if `NoOverheadTerm` else `cfg.DeltaSep`; `supercritical = deltaSep > hyst`.
   - Stay-active condition `stayActive = !math.IsInf(activeTau, 0) && (leakEst < 0.30 || rho0 < 0.60)`:
     - If `stayActive && deltaSep > 0`: `gammaReq = cfg.GammaKeep` (`1.02`)
     - Else if `stayActive`: `gammaReq = 1.06`
     - Else if `supercritical`: `gammaReq = cfg.GammaSuper` (`1.05`)
     - Else: `gammaReq = 1.0 + cfg.DeltaSub` (`1.12`).
5. **Candidate Search (`j = 1 .. B-2`):**
   - Let `checkAcc = !NoGate1 && muHat > cfg.MuMin && nErrEff >= 3.0 && hasErr`.
   - For each $j \in [1, B-2]$ ($\tau = b_j$):
     - Compute $(\tilde{S}_f, \tilde{S}_s, \tilde{E}_f, \tilde{E}_s)$ via `expSurv`/`expE` (if `PureExp`), `probePGt`/`probeEVec` (if `EpsilonP > 0 || EpsilonFull > 0`), or deterministic prefix sums.
     - Require $P_{\mathrm{fin}} = w_{f,\mathrm{frac}}\tilde{S}_f + w_{s,\mathrm{frac}}\tilde{S}_s \ge p_{\mathrm{fin},\min}$.
     - If `checkAcc`: reject if $\tilde{S}_s > \tilde{S}_f$ or $\hat{\mu}_{ec} = w_{s,\mathrm{frac}}\tilde{S}_s / P_{\mathrm{fin}} > \hat{\mu}$; and when `!PureExp`, also reject if `cumPs[j] > cumPf[j]`, `cumPs[max(0,j-1)] > cumPf[max(0,j-1)]`, `cumPs[min(B-2,j+1)] > cumPf[min(B-2,j+1)]`, or $R_s^{(1)}(b_j) < R_f^{(1)}(b_j)$.
     - Renewal latency $\widehat{T}_{ec}$ (`((1-P_fin)*tOnEst + wfFrac*E_f + wsFrac*E_s)/P_fin` if `FirstTryFree` else `(tOnEst + ...)/P_fin`).
     - Work amplification $A_{\mathrm{work}} = \frac{w_{f,\mathrm{frac}}(\tilde{E}_f + \text{leak}\max(0,\widehat{T}_f-\tilde{E}_f)) + w_{s,\mathrm{frac}}(\tilde{E}_s + \text{leak}\max(0,\widehat{T}_s-\tilde{E}_s))}{P_{\mathrm{fin}}\max(\widehat{T}_{\mathrm{mix}}, \epsilon)}$.
     - If `!NoLoadGuard`: $\hat{\rho}_{\mathrm{eff}} = \rho_0 A_{\mathrm{work}}$; if $\hat{\rho}_{\mathrm{eff}} > \rho_{\mathrm{eff,cap}}$, set `anyBlockedByLoad = true` whenever the uncongested candidate beats `t0q/gammaReq` and `g0q*gammaReq`, and skip; else $\widehat{T}_{ec,q} = \widehat{T}_{ec}/\max(1-\hat{\rho}_{\mathrm{eff}}, 0.01)$. Else $\hat{\rho}_{\mathrm{eff}} = \rho_0, \widehat{T}_{ec,q} = \widehat{T}_{ec}$.
     - $\widehat{G}_{ec,q} = (1-\hat{\mu}_{ec})/\max(\widehat{T}_{ec,q}, \epsilon)$. Accept iff $\widehat{T}_{ec,q} < \widehat{T}_{0,q}/\gamma_{\mathrm{req}}$ AND $\widehat{G}_{ec,q} > \widehat{G}_{0,q}\gamma_{\mathrm{req}}$, picking $\tau^*$ maximizing $\widehat{G}_{ec,q}$.
   - Commit: if winner found, set `activeTau = bestTau`, `activeKProbe = 1.0/bestTau`, `mode = ModeSupercrit` (if `supercritical`) else `ModeSubcrit`, `currAWorkEst = bestAWork`, update `pred*`; else `activeTau = +Inf, activeKProbe = 0, currAWorkEst = 1.0`, `mode = ModeBlockedOverload` (if `anyBlockedByLoad`) else `ModeDisabledSeparatrix`.

### 2.6 Anti-Censoring Timer Sampling (`SampleTimeout`)
Given `attemptIdx` (`0`-indexed) and `rng RngSource`:
1. If `attemptIdx + 1 >= cfg.MaxAttempts` or `math.IsInf(activeTau, 0)`: return `(0, false)` (or `+Inf` in scalar form).
2. If `cfg.Ablations.PureExp`: draw $u \in [0, 1)$, return `min(cfg.TMax, -tau*math.Log(1-u))`.
3. Else draw $u \in [0, 1)$:
   - `u < cfg.EpsilonFull` (`0.4%`): $u_{\mathrm{hi}} = \min(t_{\max}, \max(\text{DeepProbeMult}\cdot\tau, \text{DeepProbeMinSpan}))$, draw $\mathrm{Uniform}[\tau, \max(\tau, u_{\mathrm{hi}})]$.
   - `u < cfg.EpsilonFull + cfg.EpsilonP` (`8.0%`): draw $E = -\tau\ln(1-u_2)$ (mean $\tau$), return `min(tMax, tau + E)`.
   - Otherwise (`91.6%`): draw $\tau \cdot \mathrm{Uniform}[\text{JitterLow}, \text{JitterHigh}]$.

`Mode` discriminants: `ModeInit=0`, `ModeSupercrit=1`, `ModeSubcrit=2`, `ModeBlockedInversion=3`, `ModeBlockedOverload=4`, `ModeDisabledSeparatrix=5`.

---

## 3. Kubernetes API & Custom Resource Definitions (`api/v1alpha1`)

`exon` implements standard **Kubernetes Gateway API** (`sigs.k8s.io/gateway-api`, `v1`) plus two custom resources in `exon.mordor-forge.io/v1alpha1`.

### 3.1 Supported Gateway API Surface
- **`GatewayClass`** (`gateway.networking.k8s.io/v1`):
  - Reconciles any `GatewayClass` with `spec.controllerName == "exon.mordor-forge.io/gateway-controller"`. Sets condition `Accepted=True`.
- **`Gateway`** (`gateway.networking.k8s.io/v1`):
  - Supports HTTP (`protocol: HTTP`) and HTTPS (`protocol: HTTPS`, TLS terminate from Kubernetes `Secret` `kubernetes.io/tls`) listeners, `hostname` matching, and `allowedRoutes.namespaces` (`Same`, `All`, `Selector`).
  - Updates `status.addresses` and per-listener `Accepted`, `Programmed`, `ResolvedRefs`, `AttachedRoutes`.
- **`HTTPRoute`** (`gateway.networking.k8s.io/v1`):
  - Supports `parentRefs` (with `sectionName`), `hostnames`, `rules[].matches` (`PathPrefix`, `Exact`, `Headers`, `Method`), `rules[].filters` (`RequestHeaderModifier`, `ResponseHeaderModifier`, `URLRewrite`), and `rules[].backendRefs` (`Service` in core `""` group, or `ExternalBackend` in `exon.mordor-forge.io`).
  - Resolves Kubernetes `Service` backends by watching **`discovery.k8s.io/v1` `EndpointSlice`** directly (not `ClusterIP` blind forwarding) so weighted multi-pod routing and `excludePreviousEndpoint` work deterministically.
  - Supports `ReferenceGrant` (`gateway.networking.k8s.io/v1beta1`) for cross-namespace backend references; rejects ungranted cross-namespace refs fail-closed with `ResolvedRefs=False`.

### 3.2 `ExonPolicy` CRD (`exon.mordor-forge.io/v1alpha1`)

Follows Gateway API **Direct Policy Attachment** (`targetRefs`):

```yaml
apiVersion: exon.mordor-forge.io/v1alpha1
kind: ExonPolicy
metadata:
  name: llm-inference-exon
  namespace: ai-gateway
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute          # HTTPRoute | Service | ExternalBackend
      name: llm-routes
      sectionName: chat-rule   # Optional: attach to a specific HTTPRoute rule name
  enabled: true                # Default: true; false observes passively without aborting
  idempotency:
    safeMethods: ["GET", "HEAD", "OPTIONS"]        # Default
    idempotencyKeyHeader: "Idempotency-Key"        # Optional header unlocking POST/PUT/PATCH
    allowNonStandardIdempotentMethods: []          # Explicit opt-in e.g. ["POST"] for stateless LLM/MCP reads
    maxRetryBodyBytes: 262144                      # 256 KiB hard cap; larger/unbuffered bodies run unreset (1 attempt)
  classifier:
    errorStatusCodes: [429, 500, 502, 503, 504]    # Classified as OutcomeErr (terminal; informs Gate 1)
    grpcErrorCodes: [4, 8, 13, 14]                 # DEADLINE_EXCEEDED, RESOURCE_EXHAUSTED, INTERNAL, UNAVAILABLE
    retryTransportErrors: true                     # Fast failover on dial/connect refused before upstream bytes sent
    jsonRPCErrorAsErr: false                       # Opt-in bounded peek (<= 64 KiB) for MCP/JSON-RPC error objects
  streaming:
    mode: "TTFB"                                   # TTFB (default; safe for SSE/chunked/LLM streams) | Buffered
    maxResponseBufferBytes: 1048576                # Used only in Buffered mode (1 MiB cap)
  cancellation:
    defaultLeakPrior: 0.15                         # [0.0, 1.0]: 0.0 prompt GPU/local, 0.15 HTTP/2 cancel, 0.50 conservative
    excludePreviousEndpoint: true                  # Avoids re-dispatching aborted attempt to same Pod/endpoint
    telemetry:
      mode: "SelfEstimated"                        # SelfEstimated (default, p20 idle-floor) | MetricsAPI
      queryURL: ""                                 # Optional /api/v1/query base URL (VictoriaMetrics, Prometheus, Mimir, Thanos)
      query: ""                                    # Optional MetricsQL / PromQL expression returning scalar in [0, 1]
      authSecretRef:                               # Optional Bearer/Basic Secret for protected MetricsAPI endpoints
        name: ""
        key: ""
      rhoIsEffective: true                         # Enables same-snapshot deconvolution
      pollInterval: "5s"
  governor:
    rhoCrit: 0.80                                  # (0.06, 0.95]
    maxAttempts: 16                                # >= 1 (final attempt always runs unreset)
    tMin: "1ms"
    tMax: "30s"
    nWarmup: 50
    updateEvery: 16
    muMin: 0.01
    deltaInv: 0.05
    deltaSep: 0.15
    deltaSub: 0.12
    gammaSuper: 1.05
    gammaKeep: 1.02
    pFinMin: 0.25
    epsilonP: 0.08
    epsilonFull: 0.004
    jitterLow: 0.90
    jitterHigh: 1.10
    defaultTOn: "2ms"
```

**CRD `status` & Printer Columns (`kubectl get exonpolicies`):**
- Printer columns: `TARGET`, `MODE`, `TAU`, `MU_HAT`, `CV2`, `RHO_EFF`, `DAF`, `AGE`.
- `status.conditions`: `Accepted`, `Programmed` (standard Gateway API PolicyCondition semantics).
- `status.governors[]`: periodic snapshot (throttled every `10s` or on `Mode` transition, never per-request!) reporting per-route `routeKey`, `mode`, `events`, `activeTauSeconds`, `muHat`, `tFHatSeconds`, `tSHatSeconds`, `cvMix2Hat`, `deltaSep`, `rhoEst`, `predRhoEff`, `leakEst`, `predGecPerSec`, `lastUpdated`.

**Policy Precedence & Conflict Rules:**
- More specific attachment wins: `HTTPRoute(sectionName)` > `HTTPRoute` > `Service` / `ExternalBackend`.
- If two `ExonPolicy` objects target the exact same `(group, kind, name, sectionName)`, **oldest `creationTimestamp` (tie-break by lexicographic `name`) wins**; the losing policy is marked `Accepted=False, Reason=Conflicted` and never mutates traffic.

### 3.3 `ExternalBackend` CRD (`exon.mordor-forge.io/v1alpha1`)
Enables governing off-cluster HTTP/HTTPS/gRPC/MCP/LLM backends (e.g., GPU inference nodes, external SaaS APIs, private mesh services) with the exact same `HTTPRoute` + `ExonPolicy` model:

```yaml
apiVersion: exon.mordor-forge.io/v1alpha1
kind: ExternalBackend
metadata:
  name: inference-pool
  namespace: ai-gateway
spec:
  endpoints:
    - url: "https://gpu-node-1.example.internal:8000"
      weight: 1
    - url: "https://gpu-node-2.example.internal:8000"
      weight: 1
  tls:
    insecureSkipVerify: false
    caSecretRef:           # Optional Kubernetes Secret key containing PEM CA bundle
      name: internal-ca
      key: ca.crt
  authHeaders:             # Optional upstream headers injected from Secrets (NEVER logged!)
    - header: "Authorization"
      prefix: "Bearer "
      secretKeyRef:
        name: backend-token
        key: token
  transport:
    enableH2C: false       # Cleartext HTTP/2 for internal gRPC/h2c backends
    maxIdleConnsPerHost: 64
    dialTimeout: "2s"
```

---

## 4. L7 Data-Plane Execution, Streaming, & Safety Rules

### 4.1 Request Eligibility & Body Buffering
On incoming HTTP request `r` matched to a route with an attached `ExonPolicy` (`enabled: true`):
1. **Idempotency gate (fail-closed):**
   - Eligible iff `r.Method` is in `safeMethods`, OR `r.Method` is in `allowNonStandardIdempotentMethods`, OR `idempotencyKeyHeader` is non-empty and present on `r.Header`.
   - If ineligible: forward once directly (zero buffering, zero speculative abort, still optionally emit access metrics).
2. **Body replay gate:**
   - If `r.ContentLength > maxRetryBodyBytes`: bypass resetting (stream directly once, zero unbounded RAM allocation).
   - If request has a body (`r.Body != nil` and `r.Body != http.NoBody`) and is eligible: read up to `maxRetryBodyBytes + 1` bytes. If it exceeds the cap, stitch the peeked prefix + remaining reader with `io.MultiReader` and execute strictly once unreset; otherwise retain the bounded `[]byte` slice for zero-copy `bytes.NewReader` replay across attempts.
3. **Hop-by-hop & proxy headers:** Strip RFC 9110 hop-by-hop headers (`Connection`, `Proxy-Connection`, `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` unless WebSocket passthrough), preserve `X-Forwarded-For`/`Proto`/`Host`, and never log secret-injected headers or `Authorization`.

### 4.2 Streaming (`TTFB`) vs. `Buffered` Semantics (CRITICAL)
1. **`TTFB` Mode (Default — safe for SSE, MCP streaming, LLM token streaming, gRPC unary/server-streaming):**
   - `BPRG`'s attempt timer $T_{ex}$ governs the **pre-commit wait for upstream response headers (`RoundTrip` return)**.
   - While waiting for headers, if `attemptCtx` expires at $T_{ex}$ (`attemptIdx + 1 < maxAttempts`):
     - `cancelAttempt()` fires immediately → Go's `http2.Transport` transmits `RST_STREAM(CANCEL)` (or closes HTTP/1.1 TCP socket), reclaiming upstream work promptly.
     - Record `OutcomeAbort` with elapsed duration (`min(elapsed, tau)` or actual elapsed) and measure teardown/rebind `tOn` across re-dispatch.
     - Select next endpoint with `excludePreviousEndpoint` (excluding previously attempted endpoint IDs until all healthy endpoints have been tried in this request, then cycling cleanly).
   - Once upstream headers arrive before $T_{ex}$:
     - Classify headers (`statusCode`, `Grpc-Status`).
     - **Response is terminal** (matching exact BPRG renewal equations — completed `Ok` or `Err` attempts are NOT retried as aborts).
     - Record `OutcomeOk` or `OutcomeErr` with elapsed header latency, commit headers to downstream `ResponseWriter`, and stream body zero-copy with `http.Flusher` support for SSE (`text/event-stream`) / chunked responses!
2. **`Buffered` Mode (opt-in for small JSON / JSON-RPC / MCP unary calls):**
   - Attempt timer $T_{ex}$ wraps both header receipt AND reading the response body up to `maxResponseBufferBytes` (overflow immediately commits and streams unbuffered as terminal `Ok`).
   - Supports optional `jsonRPCErrorAsErr` inspection on the buffered JSON body (classifying `{"error": {...}}` as `OutcomeErr` so Gate 1 accurately tracks application-level error timing!).

### 4.3 Context Cancellation & Survivorship-Bias Guard
If the downstream client disconnects mid-attempt (`r.Context().Done()` fires before upstream completes and before $T_{ex}$ expires):
- A `defer` guard MUST record `OutcomeAbort` with actual elapsed attempt duration `time.Since(attemptStart)`.
- Never silently drop cancelled attempts; omitting aborted stalls creates survivorship bias in Kaplan–Meier survival curves.

### 4.4 Diagnostic Response Headers (Opt-in / Standard Observability)
When `policy.spec.debugHeaders: true` (default `false` in production): attach `X-Exon-Mode`, `X-Exon-Attempts`, `X-Exon-Active-Tau-Ms`, `X-Exon-Endpoint-Hash` (short non-IP hash, never leaking internal Pod IPs to untrusted clients). Always propagate W3C `traceparent` / `tracestate` headers cleanly across attempts.

---

## 5. Vendor-Neutral Observability (OpenMetrics `/metrics` + Optional OTLP/HTTP)

`exon` exposes standard **OpenMetrics 1.0 / Prometheus text exposition format** on `GET /metrics` (`:9090`), natively scrapeable by **VictoriaMetrics (`vmagent` / `VMServiceScrape`)**, **Prometheus (`ServiceMonitor`)**, Grafana Alloy / Mimir, Thanos, Datadog Agent, and the OpenTelemetry Collector with zero vendor lock-in.

- **Core deploy manifests (`config/deploy/`)** carry standard scrape annotations (`prometheus.io/scrape: "true"`, `prometheus.io/port: "9090"`, `prometheus.io/path: "/metrics"`) and MUST NOT require either VictoriaMetrics Operator CRDs or Prometheus Operator CRDs to install.
- **Optional OTLP/HTTP push export:** When `--otlp-endpoint` or `OTEL_EXPORTER_OTLP_ENDPOINT` is configured (off by default; zero overhead when unset), `exon` periodically pushes the exact same bounded-cardinality metrics and per-request/per-attempt spans over OTLP/HTTP (compatible natively with VictoriaMetrics `/opentelemetry/api/v1/push`, OpenTelemetry Collector, Tempo, Jaeger, and Datadog).
- **Inbound utilization telemetry (`telemetry.mode: MetricsAPI`):** Speaks the universal `GET <queryURL>/api/v1/query?query=<expr>` JSON protocol supported identically by **VictoriaMetrics** (MetricsQL), **Prometheus** (PromQL), **Grafana Mimir**, **Thanos**, and **Cortex**.

Every gauge/counter is labeled with `namespace`, `route`, `rule` (bounded cardinality — never high-cardinality client IPs or raw URL paths!):

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `exon_gateway_requests_total` | Counter | Labels: `namespace, route, rule, outcome, idempotent` |
| `exon_gateway_attempts_total` | Counter | Labels: `namespace, route, rule, attempt_outcome={ok,err,abort,transport_err}` |
| `exon_gateway_request_duration_seconds` | Histogram | End-to-end client-visible latency per route |
| `exon_governor_mode` | Gauge | Active `Mode` discriminant (`0..5`) |
| `exon_governor_timer_active` | Gauge | `1` when `active_tau` is finite, `0` when dormant |
| `exon_governor_active_tau_seconds` | Gauge | Current `active_tau` (`0` when dormant) |
| `exon_governor_mu_hat` | Gauge | Estimated latent error fraction $\hat{\mu}$ |
| `exon_governor_t_f_hat_seconds` / `t_s_hat_seconds` | Gauge | Estimated clean vs. degraded branch means |
| `exon_governor_cv_mix2_hat` / `delta_sep` | Gauge | Mixture dispersion $CV_{\mathrm{mix}}^2$ and separatrix margin $\Delta_{\mathrm{sep}}$ |
| `exon_governor_rho_est` / `pred_rho_eff` | Gauge | Estimated $\hat{\rho}_0$ and predicted $\hat{\rho}_{\mathrm{eff}}$ |
| `exon_governor_leak_est` / `pred_a_work` | Gauge | Estimated $\hat{\gamma}_{\mathrm{leak}}$ and work amplification $A_{\mathrm{work}}$ |
| `exon_governor_pred_goodput_per_second` | Gauge | Predicted clean goodput $\widehat{G}_{ec,q}$ |
| `exon_router_reloads_total` | Counter | Atomic router snapshot swaps (`result={ok,error}`) |

---

## 6. CLI & Runtime Entrypoints

Two small static Go binaries built from one module:

1. **`exon`** (runtime server):
   - `exon serve` — Starts the Kubernetes `controller-runtime` manager (`GatewayClass`, `Gateway`, `HTTPRoute`, `ExonPolicy`, `ExternalBackend`, `EndpointSlice`, `Secret`, `ReferenceGrant`) + L7 HTTP/HTTPS/h2c data-plane listeners + OpenMetrics `/metrics` (`:9090`) + `/healthz`/`/readyz` (`:8081`) + periodic CRD `.status` updater + optional OTLP/HTTP exporter.
     - Flags: `--gateway-class` (default `exon`), `--watch-namespace` (empty = all namespaces), `--metrics-addr` (`:9090`), `--health-addr` (`:8081`), `--http-addr` (`:8080`), `--https-addr` (`:8443`), `--otlp-endpoint` (optional, also `OTEL_EXPORTER_OTLP_ENDPOINT`), `--status-sync-interval` (`10s`), `--leader-elect`.
   - `exon standalone --config <routes.yaml>` — Runs the **exact same** L7 reverse proxy + `pkg/bprg` engine without a Kubernetes API server (supports hot reload on `SIGHUP` or file watch). Ideal for local benchmarks, CI integration tests, and direct Caddy/NGINX replacement outside Kubernetes.

2. **`exonctl`** (offline verification, replay, & SOTA benchmark tool):
   - `exonctl replay --input golden_vectors.json [--tol 1e-9]` — Deterministically replays every event and verifies all 13 checkpoints + `deconvolution_check` + `sampling_contract` (exit `0` pass, `1` mismatch).
   - `exonctl bench [--seeds 24] [--regimes all|R1..R11] [--adversarial] [--format md|json]` — Runs the paired CRN M/G/1$\times K$ discrete-event simulation benchmark suite comparing `pkg/bprg` against `NoReset`, all 5 tuned SOTA baselines, and all 4 causal ablations.
   - `exonctl inspect --input <trace.json> [--at-event N] [--bins]` — Prints JSON/table diagnostics of the Kaplan–Meier curve, moments, gates, and active `Mode`.

---

## 7. Performance & Resource Budgets

| Operation / Resource | Budget (Go on `amd64`) | Guarantee |
| :--- | :--- | :--- |
| Mutable state per route governor | **$\le 2.5\,\text{KB}$** | Shared immutable `*BinTables` + `[32]float64` $\times 3$ + `[24]float64` + scalars |
| `Governor.Observe()` (non-recompute) | **$< 80\,\text{ns/op}$, `0 allocs/op`** | Lazy decay (`massScale`), fixed-size arrays, no heap escapes |
| `Governor.Recompute()` (every 16 events) | **$< 2.0\,\mu\text{s/op}$, `0 allocs/op`** | Stack scratch arrays, L1-resident $32\times 32$ dot products |
| `Handle.SampleTimeout()` (hot dispatch) | **$< 25\,\text{ns/op}$, `0 allocs/op`** | Lock-free `atomic.Uint64` read + pooled/sharded Xoshiro256++ PRNG |
| Router lookup (`CompiledRouter.Match`) | **$< 300\,\text{ns/op}$**, lock-free | Immutable snapshot swapped via `atomic.Pointer[CompiledRouter]` |
| Container image | **$\le 25\,\text{MB}$** multi-arch (`linux/amd64`, `linux/arm64`) | `CGO_ENABLED=0`, static binary on `gcr.io/distroless/static-debian12:nonroot` |

---

## 8. Failure Modes & Defensive Edge Cases

| Condition | Exact Required Behaviour |
| :--- | :--- |
| `NaN` / `±Inf` duration passed to `Observe` | Returns `ErrNonFiniteDuration` with zero state mutation |
| Negative duration (clock jitter) | Clamped to `0.0`, mapped to bin `0` |
| Non-finite optional telemetry (`TOn`, `Rho0`, `GammaLeak`, `WRemObs`) | Ignored cleanly; never poisons EWMAs |
| `massScale < 1e-100` | Deterministically calls `flushDecay()` before bin write |
| Zero healthy endpoints in `EndpointSlice` | Returns HTTP `503 Service Unavailable` immediately without calling `Observe` as upstream latency |
| `Secret` missing or unreadable in `ExternalBackend` / TLS listener | Marks resource `ResolvedRefs=False`, refuses to swap broken route, keeps last-known-good compiled router intact |
| Conflicting `ExonPolicy` targeting same route | Oldest `creationTimestamp` wins; newer policy marked `Accepted=False, Reason=Conflicted` |
| Backend `MetricsAPI` telemetry endpoint times out/errors | Falls back gracefully to `SelfEstimated` $p_{20}$ idle-floor mode without blocking requests |
| OTLP exporter endpoint unreachable (when enabled) | Non-blocking drop-on-full bounded queue; never delays or fails proxy traffic |
| Pod rolling update on upstream `Service` | `EndpointSlice` swap updates target pool atomically while preserving existing `GovernorHandle` state for that route |
| Graceful shutdown (`SIGTERM`) | Stops accepting new connections, drains active requests up to `--shutdown-timeout` (`30s`), flushes final `.status` |
