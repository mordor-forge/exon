package sim

import (
	"math"
	"math/bits"
	"sort"

	"github.com/mordor-forge/exon/pkg/bprg"
)

// MaxAttempts is the per-request attempt cap shared by every policy.
const MaxAttempts = 16

func quantile(xs []float64, q float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	i := int(math.Ceil(q*float64(len(s)))) - 1
	return s[min(max(i, 0), len(s)-1)]
}

// pickUniform maps u to the n-th non-excluded replica.
func pickUniform(k int, excluded uint64, u float64) int {
	all := uint64(1)<<k - 1
	allowed := all &^ excluded
	if allowed == 0 {
		allowed = all
	}
	n := bits.OnesCount64(allowed)
	target := min(int(u*float64(n)), n-1)
	for i := 0; i < k; i++ {
		if allowed&(1<<i) != 0 {
			if target == 0 {
				return i
			}
			target--
		}
	}
	return 0
}

// window is a ring of recent attempt latencies with a censoring flag.
type window struct {
	v   []float64
	c   []bool
	pos int
	n   int
}

func newWindow(size int) *window { return &window{v: make([]float64, size), c: make([]bool, size)} }

func (w *window) add(x float64, censored bool) {
	w.v[w.pos], w.c[w.pos] = x, censored
	w.pos = (w.pos + 1) % len(w.v)
	if w.n < len(w.v) {
		w.n++
	}
}

func (w *window) values() []float64 { return w.v[:w.n] }

// --- NoReset ------------------------------------------------------------------

type basePolicy struct {
	k int
}

func (basePolicy) Timeout(float64, int) (float64, bool) { return 0, false }
func (basePolicy) AllowRetry(float64) bool              { return true }
func (basePolicy) Hedge(float64) (float64, bool)        { return 0, false }
func (b basePolicy) Pick(_ float64, ex uint64, u float64) int {
	return pickUniform(b.k, ex, u)
}
func (basePolicy) Observe(AttemptEvent)       {}
func (basePolicy) Telemetry(float64, float64) {}
func (basePolicy) MaxAttempts() int           { return MaxAttempts }
func (basePolicy) FinalMode() string          { return "" }

// NoReset never aborts: one attempt, no timer.
type NoReset struct{ basePolicy }

// Name implements Policy.
func (NoReset) Name() string { return "NoReset" }

// --- TailQuantileTB ---------------------------------------------------------------

// TailQuantileTB times out at the q-quantile of recent attempt latencies
// and retries within a token-bucket retry budget (10% of requests, burst
// 10), the common gRPC/Finagle-style production default.
type TailQuantileTB struct {
	basePolicy
	q      float64
	name   string
	win    *window
	tau    float64
	since  int
	tokens float64
}

// NewTailQuantileTB builds the baseline for quantile q.
func NewTailQuantileTB(k int, q float64, name string) *TailQuantileTB {
	return &TailQuantileTB{basePolicy: basePolicy{k}, q: q, name: name, win: newWindow(1000), tokens: 10}
}

// Name implements Policy.
func (p *TailQuantileTB) Name() string { return p.name }

// Timeout implements Policy.
func (p *TailQuantileTB) Timeout(_ float64, attempt int) (float64, bool) {
	if attempt == 0 {
		p.tokens = min(10, p.tokens+0.1)
	}
	if p.win.n < 50 || p.tau <= 0 {
		return 0, false
	}
	return p.tau, true
}

// AllowRetry spends a retry token.
func (p *TailQuantileTB) AllowRetry(float64) bool {
	if p.tokens >= 1 {
		p.tokens--
		return true
	}
	return false
}

// Observe implements Policy.
func (p *TailQuantileTB) Observe(ev AttemptEvent) {
	p.win.add(ev.Elapsed, ev.Outcome == Abort)
	if p.since++; p.since >= 32 {
		p.since = 0
		p.tau = quantile(p.win.values(), p.q)
	}
}

// --- LubyRestart ------------------------------------------------------------------

// luby returns the i-th (1-based) term of Luby's universal restart sequence.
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

// LubyRestart restarts attempt k after unit*luby(k+1), where unit is twice
// the running median attempt latency (Luby, Sinclair & Zuckerman 1993).
type LubyRestart struct {
	basePolicy
	win   *window
	unit  float64
	since int
}

// NewLubyRestart builds the baseline.
func NewLubyRestart(k int) *LubyRestart {
	return &LubyRestart{basePolicy: basePolicy{k}, win: newWindow(1000)}
}

// Name implements Policy.
func (*LubyRestart) Name() string { return "LubyRestart" }

// Timeout implements Policy.
func (p *LubyRestart) Timeout(_ float64, attempt int) (float64, bool) {
	if p.win.n < 50 || p.unit <= 0 {
		return 0, false
	}
	return p.unit * luby(attempt+1), true
}

// Observe implements Policy.
func (p *LubyRestart) Observe(ev AttemptEvent) {
	p.win.add(ev.Elapsed, ev.Outcome == Abort)
	if p.since++; p.since >= 32 {
		p.since = 0
		p.unit = 2 * quantile(p.win.values(), 0.5)
	}
}

// --- LatOnlyEmpirical ---------------------------------------------------------------

// LatOnlyEmpirical picks the renewal-optimal restart timer from a censored
// Kaplan-Meier estimate of attempt latency, treating every completion (ok
// or error) as success and ignoring load: the classic latency-only optimum.
type LatOnlyEmpirical struct {
	basePolicy
	win    *window
	tau    float64
	tOn    float64
	since  int
	active bool
}

// NewLatOnlyEmpirical builds the baseline.
func NewLatOnlyEmpirical(k int) *LatOnlyEmpirical {
	return &LatOnlyEmpirical{basePolicy: basePolicy{k}, win: newWindow(1000), tOn: 0.002}
}

// Name implements Policy.
func (*LatOnlyEmpirical) Name() string { return "LatOnlyEmpirical" }

// Timeout implements Policy.
func (p *LatOnlyEmpirical) Timeout(float64, int) (float64, bool) {
	if !p.active {
		return 0, false
	}
	return p.tau, true
}

// Observe implements Policy.
func (p *LatOnlyEmpirical) Observe(ev AttemptEvent) {
	p.win.add(ev.Elapsed, ev.Outcome == Abort)
	if ev.HasTOn {
		p.tOn = 0.9*p.tOn + 0.1*ev.TOn
	}
	if p.since++; p.since >= 64 && p.win.n >= 100 {
		p.since = 0
		p.recompute()
	}
}

func (p *LatOnlyEmpirical) recompute() {
	n := p.win.n
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return p.win.v[idx[a]] < p.win.v[idx[b]] })
	// Kaplan-Meier with censoring; cumulative E[min(S,t)] by integration.
	surv, atRisk := 1.0, float64(n)
	prevT, eMin := 0.0, 0.0
	best, bestT := math.Inf(1), 0.0
	for _, i := range idx {
		t := p.win.v[i]
		eMin += surv * (t - prevT)
		prevT = t
		if !p.win.c[i] {
			surv *= 1 - 1/atRisk
		}
		atRisk--
		f := 1 - surv
		if f > 0.05 {
			if cost := (eMin + surv*p.tOn) / f; cost < best {
				best, bestT = cost, t
			}
		}
	}
	noReset := eMin // restricted mean over the observed horizon
	p.active = surv <= 1e-9 && best < 0.95*noReset || surv > 1e-9 && best < 0.95*noReset
	p.tau = bestT
}

// --- LoadAwareHedge ---------------------------------------------------------------

// LoadAwareHedge sends one hedge to another replica after the p95 attempt
// latency (Dean & Barroso, "The Tail at Scale"), within a 10% hedge budget,
// and suppresses hedging when measured utilization exceeds 0.5.
type LoadAwareHedge struct {
	basePolicy
	win    *window
	delay  float64
	since  int
	tokens float64
	rho    float64
}

// NewLoadAwareHedge builds the baseline.
func NewLoadAwareHedge(k int) *LoadAwareHedge {
	return &LoadAwareHedge{basePolicy: basePolicy{k}, win: newWindow(1000), tokens: 10}
}

// Name implements Policy.
func (*LoadAwareHedge) Name() string { return "LoadAwareHedge" }

// Hedge implements Policy.
func (p *LoadAwareHedge) Hedge(float64) (float64, bool) {
	p.tokens = min(10, p.tokens+0.1)
	if p.win.n < 50 || p.delay <= 0 || p.rho > 0.5 || p.tokens < 1 {
		return 0, false
	}
	p.tokens--
	return p.delay, true
}

// MaxAttempts: primary + one hedge.
func (*LoadAwareHedge) MaxAttempts() int { return 2 }

// Telemetry implements Policy.
func (p *LoadAwareHedge) Telemetry(_, rho float64) { p.rho = rho }

// Observe implements Policy.
func (p *LoadAwareHedge) Observe(ev AttemptEvent) {
	p.win.add(ev.Elapsed, ev.Outcome == Abort)
	if p.since++; p.since >= 32 {
		p.since = 0
		p.delay = quantile(p.win.values(), 0.95)
	}
}

// --- AdaptiveOutlierBreaker -------------------------------------------------------

// AdaptiveOutlierBreaker is Envoy-style outlier detection: a replica with 5
// consecutive failures (errors or p99 timeouts) is ejected for 30s times its
// ejection count (at most half the pool), plus one retry at the p99 timer.
type AdaptiveOutlierBreaker struct {
	basePolicy
	win         *window
	tau         float64
	since       int
	consecutive []int
	ejectUntil  []float64
	ejections   []int
}

// NewAdaptiveOutlierBreaker builds the baseline.
func NewAdaptiveOutlierBreaker(k int) *AdaptiveOutlierBreaker {
	return &AdaptiveOutlierBreaker{basePolicy: basePolicy{k}, win: newWindow(1000),
		consecutive: make([]int, k), ejectUntil: make([]float64, k), ejections: make([]int, k)}
}

// Name implements Policy.
func (*AdaptiveOutlierBreaker) Name() string { return "AdaptiveOutlierBreaker" }

// MaxAttempts: one retry.
func (*AdaptiveOutlierBreaker) MaxAttempts() int { return 2 }

// Timeout implements Policy.
func (p *AdaptiveOutlierBreaker) Timeout(float64, int) (float64, bool) {
	if p.win.n < 50 || p.tau <= 0 {
		return 0, false
	}
	return p.tau, true
}

// Pick avoids ejected replicas.
func (p *AdaptiveOutlierBreaker) Pick(now float64, ex uint64, u float64) int {
	var ejected uint64
	for i, t := range p.ejectUntil {
		if t > now {
			ejected |= 1 << i
		}
	}
	all := uint64(1)<<p.k - 1
	if all&^(ex|ejected) != 0 {
		return pickUniform(p.k, ex|ejected, u)
	}
	return pickUniform(p.k, ex, u)
}

// Observe implements Policy.
func (p *AdaptiveOutlierBreaker) Observe(ev AttemptEvent) {
	p.win.add(ev.Elapsed, ev.Outcome == Abort)
	if p.since++; p.since >= 32 {
		p.since = 0
		p.tau = quantile(p.win.values(), 0.99)
	}
	if ev.Outcome == Ok {
		p.consecutive[ev.Replica] = 0
		return
	}
	p.consecutive[ev.Replica]++
	if p.consecutive[ev.Replica] < 5 {
		return
	}
	p.consecutive[ev.Replica] = 0
	active := 0
	for _, t := range p.ejectUntil {
		if t > ev.Now {
			active++
		}
	}
	if active >= p.k/2 {
		return
	}
	p.ejections[ev.Replica]++
	p.ejectUntil[ev.Replica] = ev.Now + 30*float64(p.ejections[ev.Replica])
}

// --- BPRG ---------------------------------------------------------------------------

// BPRG drives a real bprg.Governor exactly as the proxy does: attempt
// outcome + elapsed, measured rebind overhead and (optionally) MetricsAPI
// utilization with rhoIsEffective=true.
type BPRG struct {
	basePolicy
	name   string
	g      *bprg.Governor
	rng    *bprg.DeterministicRng
	rho    float64
	hasRho bool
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
func (p *BPRG) Telemetry(_, rho float64) { p.rho, p.hasRho = rho, true }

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
	if p.hasRho {
		obs.HasRho0, obs.Rho0, obs.RhoIsEffective = true, min(max(p.rho, 0), 1), true
	}
	_ = p.g.Observe(obs)
}

// FinalMode implements Policy.
func (p *BPRG) FinalMode() string { return p.g.Snapshot().Mode.String() }

// Governor exposes the underlying governor (diagnostics).
func (p *BPRG) Governor() *bprg.Governor { return p.g }
