package sim

import (
	"math"
	"sort"

	"github.com/mordor-forge/exon/pkg/bprg"
)

// MaxAttempts is the per-request attempt cap shared by every policy.
const MaxAttempts = 16

// Shared baseline cadence (canonical): estimators activate after
// warmupCompleted completed (ok/err) observations and refresh every
// updateEvery observations after that.
const (
	warmupCompleted = 50
	updateEvery     = 16
)

func quantile(xs []float64, q float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	i := int(math.Ceil(q*float64(len(s)))) - 1
	return s[min(max(i, 0), len(s)-1)]
}

// pickUniform maps u to one of k replicas.
func pickUniform(k int, u float64) int { return min(int(u*float64(k)), k-1) }

// kmWindow is a ring of the last W attempt durations with an observed
// (completed) / censored (aborted) flag, plus a discrete Kaplan-Meier
// quantile.
type kmWindow struct {
	d   []float64
	obs []bool
	pos int
	n   int
	idx []int
}

func newKMWindow(w int) *kmWindow {
	return &kmWindow{d: make([]float64, w), obs: make([]bool, w), idx: make([]int, 0, w)}
}

func (w *kmWindow) add(d float64, observed bool) {
	w.d[w.pos], w.obs[w.pos] = d, observed
	w.pos = (w.pos + 1) % len(w.d)
	if w.n < len(w.d) {
		w.n++
	}
}

// Quantile returns the smallest duration at which the discrete KM
// completion CDF reaches q, treating aborts as right-censored. Entries are
// sorted by (d, observed before censored), so a completion tied with an
// abort counts the abort as still at risk. It returns +Inf when censoring
// keeps the KM CDF below q.
func (w *kmWindow) Quantile(q float64) float64 {
	w.idx = w.idx[:0]
	for i := 0; i < w.n; i++ {
		w.idx = append(w.idx, i)
	}
	sort.Slice(w.idx, func(a, b int) bool {
		ia, ib := w.idx[a], w.idx[b]
		if w.d[ia] != w.d[ib] {
			return w.d[ia] < w.d[ib]
		}
		return w.obs[ia] && !w.obs[ib]
	})
	surv, atRisk := 1.0, float64(w.n)
	for _, i := range w.idx {
		if w.obs[i] {
			surv *= 1 - 1/atRisk
			if 1-surv >= q-1e-12 {
				return w.d[i]
			}
		}
		atRisk--
	}
	return math.Inf(1)
}

// kmEstimator is the shared warmup/update cadence around a kmWindow.
type kmEstimator struct {
	win       *kmWindow
	q         float64
	completed int
	since     int
	warm      bool
	est       float64 // +Inf until warm (or while censoring hides the quantile)
}

func newKMEstimator(w int, q float64) kmEstimator {
	return kmEstimator{win: newKMWindow(w), q: q, est: math.Inf(1)}
}

func (e *kmEstimator) observe(ev AttemptEvent) {
	done := ev.Outcome != Abort
	e.win.add(ev.Elapsed, done)
	if done {
		e.completed++
	}
	if e.completed < warmupCompleted {
		return
	}
	e.since++
	if !e.warm || e.since >= updateEvery {
		e.est = e.win.Quantile(e.q)
		e.since, e.warm = 0, true
	}
}

// --- NoReset ------------------------------------------------------------------

type basePolicy struct {
	k int
}

func (basePolicy) Timeout(float64, int) (float64, bool) { return 0, false }
func (b basePolicy) Pick(_, u float64) int              { return pickUniform(b.k, u) }
func (basePolicy) Observe(AttemptEvent)                 {}
func (basePolicy) Telemetry(_, _, _ float64)            {}
func (basePolicy) MaxAttempts() int                     { return MaxAttempts }
func (basePolicy) FinalMode() string                    { return "" }

// NoReset never aborts: T_ex = +Inf.
type NoReset struct{ basePolicy }

// Name implements Policy.
func (NoReset) Name() string { return "NoReset" }

// --- TailQuantileTB ---------------------------------------------------------------

// TailQuantileTB times out at the q-quantile of a W=200 censored KM window
// and retries within a 10% token bucket: cap 10, +0.10 per completed
// (ok/err) attempt, -1.0 per abort; no timer (+Inf) while tokens < 1.
type TailQuantileTB struct {
	basePolicy
	name   string
	km     kmEstimator
	tokens float64
}

// NewTailQuantileTB builds the baseline for quantile q.
func NewTailQuantileTB(k int, q float64, name string) *TailQuantileTB {
	return &TailQuantileTB{basePolicy: basePolicy{k}, name: name, km: newKMEstimator(200, q), tokens: 10}
}

// Name implements Policy.
func (p *TailQuantileTB) Name() string { return p.name }

// Timeout implements Policy.
func (p *TailQuantileTB) Timeout(float64, int) (float64, bool) {
	if p.tokens < 1-1e-9 || math.IsInf(p.km.est, 1) { // tolerance: 10 x 0.10 must refill one token
		return 0, false
	}
	return p.km.est, true
}

// Observe implements Policy.
func (p *TailQuantileTB) Observe(ev AttemptEvent) {
	if ev.Outcome == Abort {
		p.tokens--
	} else {
		p.tokens = min(10, p.tokens+0.10)
	}
	p.km.observe(ev)
}

// Tokens exposes the bucket level (tests).
func (p *TailQuantileTB) Tokens() float64 { return p.tokens }

// --- LubyRestart ------------------------------------------------------------------

// luby returns the i-th (1-based) term of Luby's universal restart
// sequence 1, 1, 2, 1, 1, 2, 4, ...
func luby(i int) float64 {
	for k := 1; ; k++ {
		if i == (1<<k)-1 {
			return float64(int(1) << (k - 1))
		}
		if i >= 1<<(k-1) && i < (1<<k)-1 {
			return luby(i - (1 << (k - 1)) + 1)
		}
	}
}

// LubyRestart restarts attempt k (0-based) after u0*luby(k+1) with
// u0 = max(0.001, KM_p50) over a W=200 censored window (Luby, Sinclair &
// Zuckerman 1993).
type LubyRestart struct {
	basePolicy
	km kmEstimator
}

// NewLubyRestart builds the baseline.
func NewLubyRestart(k int) *LubyRestart {
	return &LubyRestart{basePolicy: basePolicy{k}, km: newKMEstimator(200, 0.5)}
}

// Name implements Policy.
func (*LubyRestart) Name() string { return "LubyRestart" }

// Unit is u0 (+Inf until warm).
func (p *LubyRestart) Unit() float64 {
	if math.IsInf(p.km.est, 1) {
		return p.km.est
	}
	return max(0.001, p.km.est)
}

// Timeout implements Policy.
func (p *LubyRestart) Timeout(_ float64, attempt int) (float64, bool) {
	u := p.Unit()
	if math.IsInf(u, 1) {
		return 0, false
	}
	return u * luby(attempt+1), true
}

// Observe implements Policy.
func (p *LubyRestart) Observe(ev AttemptEvent) { p.km.observe(ev) }

// --- LatOnlyEmpirical ---------------------------------------------------------------

// LatOnlyConfig is the bprg configuration that turns the governor into the
// latency-only renewal optimizer: the same 32-bin competing-risks KM
// estimator and jitter/probe timer sampler, no Gate 1, no load guard, no
// Gate 2 hysteresis, and a 0.5% improvement bar (best T_ec initialized to
// t_0/1.005).
func LatOnlyConfig() bprg.Config {
	cfg := bprg.DefaultConfig()
	cfg.Ablations.NoGate1 = true
	cfg.Ablations.NoLoadGuard = true
	cfg.DeltaSep = 0
	cfg.GammaSuper = 1.005
	cfg.GammaKeep = 1.005
	cfg.DeltaSub = 0.005
	return cfg
}

// LatOnlyEmpirical minimizes the estimated T_ec(tau). Every completion
// (ok or error) is fed to the shared estimator as a completion, so the
// objective (1-mu_ec)/T_ec reduces to 1/T_ec; aborts stay censored.
type LatOnlyEmpirical struct {
	basePolicy
	g   *bprg.Governor
	rng *bprg.DeterministicRng
}

// NewLatOnlyEmpirical builds the baseline.
func NewLatOnlyEmpirical(k int, seed uint64) *LatOnlyEmpirical {
	g, err := bprg.NewGovernor(LatOnlyConfig())
	if err != nil {
		panic(err)
	}
	return &LatOnlyEmpirical{basePolicy: basePolicy{k}, g: g, rng: bprg.NewDeterministicRng(seed)}
}

// Name implements Policy.
func (*LatOnlyEmpirical) Name() string { return "LatOnlyEmpirical" }

// Timeout implements Policy.
func (p *LatOnlyEmpirical) Timeout(_ float64, attempt int) (float64, bool) {
	return p.g.SampleTimeout(attempt, p.rng)
}

// Observe implements Policy.
func (p *LatOnlyEmpirical) Observe(ev AttemptEvent) {
	obs := bprg.Observation{DurationSecs: ev.Elapsed, Outcome: bprg.OutcomeOk}
	if ev.Outcome == Abort {
		obs.Outcome = bprg.OutcomeAbort
	}
	if ev.HasTOn {
		obs.HasTOn, obs.TOnSecs = true, ev.TOn
	}
	_ = p.g.Observe(obs)
}

// ActiveTau exposes the cutoff (tests).
func (p *LatOnlyEmpirical) ActiveTau() float64 { return p.g.ActiveTau() }

// --- LoadAwareHedge ---------------------------------------------------------------

// LoadAwareHedge is a LAEDGE-style concurrency-1 (restart, never
// parallel) queue-gated restarter: timer = KM p90 over a W=250 censored
// window, active only while the observed utilization rho_hat0 < 0.70,
// and 5% of attempts run as unbounded shadow probes (+Inf) so the window
// keeps seeing the uncensored tail. Without telemetry rho_hat0 is unknown
// and treated as 0 (always active).
type LoadAwareHedge struct {
	basePolicy
	km  kmEstimator
	rho float64
	rng *bprg.DeterministicRng
}

// NewLoadAwareHedge builds the baseline.
func NewLoadAwareHedge(k int, seed uint64) *LoadAwareHedge {
	return &LoadAwareHedge{basePolicy: basePolicy{k}, km: newKMEstimator(250, 0.90), rng: bprg.NewDeterministicRng(seed)}
}

// Name implements Policy.
func (*LoadAwareHedge) Name() string { return "LoadAwareHedge" }

// Timeout implements Policy.
func (p *LoadAwareHedge) Timeout(float64, int) (float64, bool) {
	if p.rho >= 0.70 || math.IsInf(p.km.est, 1) {
		return 0, false
	}
	if p.rng.Float64() < 0.05 {
		return 0, false // shadow probe
	}
	return p.km.est, true
}

// Telemetry implements Policy.
func (p *LoadAwareHedge) Telemetry(_, rho, _ float64) { p.rho = rho }

// Observe implements Policy.
func (p *LoadAwareHedge) Observe(ev AttemptEvent) { p.km.observe(ev) }

// --- AdaptiveOutlierBreaker -------------------------------------------------------

// AdaptiveOutlierBreaker combines a Netflix Gradient2 latency gradient
// with Envoy-style z-score outlier ejection; it never times out
// (T_ex = +Inf) and only routes around ejected replicas.
//
// Per replica it keeps EWMA latency and error rate (alpha 0.05). Every 8
// completions, when at least 5 replicas have >= 16 samples, an eligible
// replica is ejected if its EWMA latency exceeds
// max(med*5*clamp(long_rtt/short_rtt, 0.5, 1), med+0.050) or its EWMA error
// rate exceeds max(mean+2*std, 0.40), where med is the median replica
// EWMA latency, short_rtt the alpha-0.05 cluster latency EWMA and long_rtt
// a 600-sample (alpha 1/600) EWMA. Ejection lasts 48 completions times
// 2^(strikes-1), capped at 8x, for at most 25% of the pool. 1% of picks
// probe uniformly over all replicas.
type AdaptiveOutlierBreaker struct {
	basePolicy
	rng        *bprg.DeterministicRng
	lat, err   []float64
	n          []int
	strikes    []int
	ejectUntil []int // completion count at which the ejection ends
	shortRTT   float64
	longRTT    float64
	nAll       int
}

// AOB parameters (canonical).
const (
	aobAlpha        = 0.05
	aobLongAlpha    = 1.0 / 600
	aobMinPerRep    = 16
	aobMinReplicas  = 5
	aobUpdateEvery  = 8
	aobLatMult      = 5.0
	aobLatFloor     = 0.050
	aobErrZ         = 2.0
	aobErrFloor     = 0.40
	aobCooldown     = 48
	aobMaxBackoff   = 8
	aobMaxEjectFrac = 0.25
	aobProbe        = 0.01
)

// NewAdaptiveOutlierBreaker builds the baseline.
func NewAdaptiveOutlierBreaker(k int, seed uint64) *AdaptiveOutlierBreaker {
	return &AdaptiveOutlierBreaker{basePolicy: basePolicy{k}, rng: bprg.NewDeterministicRng(seed),
		lat: make([]float64, k), err: make([]float64, k), n: make([]int, k),
		strikes: make([]int, k), ejectUntil: make([]int, k)}
}

// Name implements Policy.
func (*AdaptiveOutlierBreaker) Name() string { return "AdaptiveOutlierBreaker" }

func (p *AdaptiveOutlierBreaker) ejected(i int) bool { return p.ejectUntil[i] > p.nAll }

// Ejected reports the current ejection set (tests).
func (p *AdaptiveOutlierBreaker) Ejected() []int {
	var out []int
	for i := 0; i < p.k; i++ {
		if p.ejected(i) {
			out = append(out, i)
		}
	}
	return out
}

// Pick routes uniformly over non-ejected replicas (1% uniform probes).
func (p *AdaptiveOutlierBreaker) Pick(_, u float64) int {
	if p.rng.Float64() < aobProbe {
		return pickUniform(p.k, u)
	}
	var live []int
	for i := 0; i < p.k; i++ {
		if !p.ejected(i) {
			live = append(live, i)
		}
	}
	if len(live) == 0 {
		return pickUniform(p.k, u)
	}
	return live[min(int(u*float64(len(live))), len(live)-1)]
}

// Observe implements Policy.
func (p *AdaptiveOutlierBreaker) Observe(ev AttemptEvent) {
	if ev.Outcome == Abort {
		return
	}
	i, d := ev.Replica, ev.Elapsed
	e := 0.0
	if ev.Outcome == Err {
		e = 1
	}
	if p.n[i] == 0 {
		p.lat[i], p.err[i] = d, e
	} else {
		p.lat[i] += aobAlpha * (d - p.lat[i])
		p.err[i] += aobAlpha * (e - p.err[i])
	}
	p.n[i]++
	if p.nAll == 0 {
		p.shortRTT, p.longRTT = d, d
	} else {
		p.shortRTT += aobAlpha * (d - p.shortRTT)
		p.longRTT += aobLongAlpha * (d - p.longRTT)
	}
	p.nAll++
	if p.nAll%aobUpdateEvery == 0 {
		p.detect()
	}
}

func (p *AdaptiveOutlierBreaker) detect() {
	var el []int
	for i := 0; i < p.k; i++ {
		if p.n[i] >= aobMinPerRep {
			el = append(el, i)
		}
	}
	if len(el) < aobMinReplicas {
		return
	}
	lats := make([]float64, len(el))
	mean := 0.0
	for j, i := range el {
		lats[j] = p.lat[i]
		mean += p.err[i]
	}
	mean /= float64(len(el))
	v := 0.0
	for _, i := range el {
		v += (p.err[i] - mean) * (p.err[i] - mean)
	}
	std := math.Sqrt(v / float64(len(el)))
	sort.Float64s(lats)
	med := lats[len(lats)/2]
	if len(lats)%2 == 0 {
		med = (lats[len(lats)/2-1] + lats[len(lats)/2]) / 2
	}
	grad := 1.0
	if p.shortRTT > 0 {
		grad = min(1, max(0.5, p.longRTT/p.shortRTT))
	}
	latThresh := max(med*aobLatMult*grad, med+aobLatFloor)
	errThresh := max(mean+aobErrZ*std, aobErrFloor)
	maxEj := int(aobMaxEjectFrac * float64(p.k))
	nEj := len(p.Ejected())
	for _, i := range el {
		if nEj >= maxEj {
			return
		}
		if p.ejected(i) || (p.lat[i] <= latThresh && p.err[i] <= errThresh) {
			continue
		}
		p.strikes[i]++
		mult := min(1<<min(p.strikes[i]-1, 30), aobMaxBackoff)
		p.ejectUntil[i] = p.nAll + aobCooldown*mult
		nEj++
	}
}

// --- BPRG ---------------------------------------------------------------------------

// BPRG drives a real bprg.Governor exactly as the proxy does: attempt
// outcome + elapsed, measured rebind overhead and, with "observed"
// telemetry, rolling utilization (rhoIsEffective=true) and gamma_leak.
type BPRG struct {
	basePolicy
	name   string
	g      *bprg.Governor
	rng    *bprg.DeterministicRng
	rho    float64
	gamma  float64
	hasTel bool
}

// NewBPRG builds a governor policy from cfg.
func NewBPRG(k int, name string, cfg bprg.Config, seed uint64) *BPRG {
	g, err := bprg.NewGovernor(cfg)
	if err != nil {
		panic(err)
	}
	return &BPRG{basePolicy: basePolicy{k}, name: name, g: g, rng: bprg.NewDeterministicRng(seed)}
}

// Name implements Policy.
func (p *BPRG) Name() string { return p.name }

// Timeout implements Policy.
func (p *BPRG) Timeout(_ float64, attempt int) (float64, bool) {
	return p.g.SampleTimeout(attempt, p.rng)
}

// Telemetry implements Policy.
func (p *BPRG) Telemetry(_, rho, gamma float64) { p.rho, p.gamma, p.hasTel = rho, gamma, true }

// Observe implements Policy.
func (p *BPRG) Observe(ev AttemptEvent) {
	obs := bprg.Observation{DurationSecs: ev.Elapsed}
	switch ev.Outcome {
	case Ok:
		obs.Outcome = bprg.OutcomeOk
	case Err:
		obs.Outcome = bprg.OutcomeErr
	default:
		obs.Outcome = bprg.OutcomeAbort
	}
	if ev.HasTOn {
		obs.HasTOn, obs.TOnSecs = true, ev.TOn
	}
	if p.hasTel {
		obs.HasRho0, obs.Rho0, obs.RhoIsEffective = true, min(max(p.rho, 0), 1), true
		obs.HasGammaLeak, obs.GammaLeak = true, p.gamma
	}
	_ = p.g.Observe(obs)
}

// FinalMode implements Policy.
func (p *BPRG) FinalMode() string { return p.g.Snapshot().Mode.String() }

// Governor exposes the underlying governor (diagnostics).
func (p *BPRG) Governor() *bprg.Governor { return p.g }
