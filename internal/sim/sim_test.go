package sim

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

// recorder is a NoReset policy that records everything the simulator tells
// it (routing outcomes per replica, telemetry calls).
type recorder struct {
	NoReset
	events    []AttemptEvent
	telemetry int
	rhos      []float64
	gammas    []float64
}

func (r *recorder) Observe(ev AttemptEvent) { r.events = append(r.events, ev) }
func (r *recorder) Telemetry(_, rho, gamma float64) {
	r.telemetry++
	r.rhos = append(r.rhos, rho)
	r.gammas = append(r.gammas, gamma)
}

func newRecorder() *recorder { return &recorder{NoReset: NoReset{basePolicy{K}}} }

func regime(t *testing.T, prefix string) *Regime {
	t.Helper()
	for _, r := range Regimes(true) {
		if strings.HasPrefix(r.Name, prefix+"_") {
			return r
		}
	}
	t.Fatalf("no regime %s", prefix)
	return nil
}

func TestRunDeterministic(t *testing.T) {
	reg := regime(t, "R1")
	for _, name := range []string{PolBPRG, PolNoReset, PolTQ95, PolLuby, PolLatOnly, PolHedge, PolBreaker} {
		a := Run(&reg.Work, NewPolicy(name, reg, 7), 7)
		b := Run(&reg.Work, NewPolicy(name, reg, 7), 7)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("%s: same seed produced different results", name)
		}
		c := Run(&reg.Work, NewPolicy(name, reg, 8), 8)
		if reflect.DeepEqual(a, c) {
			t.Fatalf("%s: different seeds produced identical results", name)
		}
	}
}

// TestCRNPairing: within a (regime, seed) every policy sees the same N
// requests, arrivals and first-attempt draws.
func TestCRNPairing(t *testing.T) {
	reg := regime(t, "R1")
	base := Run(&reg.Work, NewPolicy(PolNoReset, reg, 11), 11)
	if base.Requests != reg.Work.NReq() || base.Unfinished != 0 {
		t.Fatalf("NoReset: %d requests (%d unfinished), want %d", base.Requests, base.Unfinished, reg.Work.NReq())
	}
	for _, name := range PolicyNames {
		r := Run(&reg.Work, NewPolicy(name, reg, 11), 11)
		if r.Requests != base.Requests || r.Window != base.Window {
			t.Fatalf("%s: %d requests window %v, NoReset %d window %v", name, r.Requests, r.Window, base.Requests, base.Window)
		}
	}
	// A policy that never times out reproduces NoReset bit for bit.
	rec := newRecorder()
	if got := Run(&reg.Work, rec, 11); got.Gec() != base.Gec() || got.MuEc() != base.MuEc() || got.BusyTime != base.BusyTime {
		t.Fatalf("recorder diverged from NoReset: %+v vs %+v", got, base)
	}
}

// TestArrivalRate: lambda = rho0*K/<T_mix> makes NoReset's measured
// utilization track rho0 at low load.
func TestArrivalRate(t *testing.T) {
	for _, p := range []string{"R1", "R3", "R9", "R11"} {
		reg := regime(t, p)
		sum := 0.0
		for s := uint64(0); s < 6; s++ {
			sum += Run(&reg.Work, NewPolicy(PolNoReset, reg, BaseSeed+s), BaseSeed+s).RhoEff()
		}
		if rho := sum / 6; math.Abs(rho-0.25) > 0.03 {
			t.Errorf("%s: NoReset rho_eff %.3f, want ~0.25", p, rho)
		}
	}
}

func TestDistributionMeans(t *testing.T) {
	r := NewRand(42)
	cases := []Dist{
		LN{0.020, 0.35}, LN{0.085, 0.75}, Expo{0.030}, Erlang{8, 0.020}, GammaCV{0.030, 1.10},
		HExp{0.025, 0.40, 0.045, 0.700}, Unif{0.008, 0.012},
		Mixture(0.35, Dist(LN{0.018, 0.20}), 0.65, Dist(LN{0.095, 0.20})),
	}
	const n = 200000
	for _, d := range cases {
		s, s2 := 0.0, 0.0
		for i := 0; i < n; i++ {
			x := d.Sample(r)
			if x < 0 {
				t.Fatalf("%s: negative sample %v", d, x)
			}
			s += x
			s2 += x * x
		}
		m := s / n
		if math.Abs(m-d.Mean())/d.Mean() > 0.02 {
			t.Errorf("%s: sample mean %.5f, Mean() %.5f", d, m, d.Mean())
		}
		if g, ok := d.(GammaCV); ok {
			cv2 := (s2/n - m*m) / (m * m)
			if math.Abs(cv2-g.CV2) > 0.05 {
				t.Errorf("%s: CV^2 %.3f", d, cv2)
			}
		}
		if e, ok := d.(Erlang); ok {
			cv2 := (s2/n - m*m) / (m * m)
			if math.Abs(cv2-1/float64(e.K)) > 0.01 {
				t.Errorf("%s: CV^2 %.3f, want %.3f", d, cv2, 1/float64(e.K))
			}
		}
	}
}

func TestKMQuantileCensoring(t *testing.T) {
	w := newKMWindow(10)
	for _, d := range []float64{1, 2, 3, 4} {
		w.add(d, true)
	}
	if q := w.Quantile(0.5); q != 2 {
		t.Fatalf("uncensored median = %v, want 2", q)
	}
	// Censoring at 1.5 removes one subject from the risk set without an
	// event: S(1)=4/5, S(2)=4/5*2/3=0.533, S(3)=0.267. The KM median is 3,
	// where dropping or counting the abort as a completion would give 2.
	w = newKMWindow(10)
	for _, e := range []struct {
		d   float64
		obs bool
	}{{1, true}, {1.5, false}, {2, true}, {3, true}, {4, true}} {
		w.add(e.d, e.obs)
	}
	if q := w.Quantile(0.5); q != 3 {
		t.Fatalf("censored median = %v, want 3", q)
	}
	if q := w.Quantile(0.40); q != 2 {
		t.Fatalf("censored p40 = %v, want 2", q)
	}
	// Ties: an observed completion sorts before a censored abort at the
	// same duration, so the abort is still at risk: S(1) = 1 - 1/2.
	w = newKMWindow(10)
	w.add(1, false)
	w.add(1, true)
	if q := w.Quantile(0.5); q != 1 {
		t.Fatalf("tie median = %v, want 1", q)
	}
	// Heavy censoring beyond the last event keeps the KM CDF at 1/6 < q:
	// +Inf. (Censoring before the only event would not: S drops to 0.)
	w = newKMWindow(10)
	w.add(0.5, true)
	for i := 0; i < 5; i++ {
		w.add(1, false)
	}
	if q := w.Quantile(0.95); !math.IsInf(q, 1) {
		t.Fatalf("censored-out p95 = %v, want +Inf", q)
	}
	// Ring semantics: only the last W entries count.
	w = newKMWindow(3)
	for _, d := range []float64{100, 100, 100, 1, 2, 3} {
		w.add(d, true)
	}
	if q := w.Quantile(0.99); q != 3 {
		t.Fatalf("window p99 = %v, want 3", q)
	}
}

func TestKMEstimatorCadence(t *testing.T) {
	e := newKMEstimator(200, 0.5)
	for i := 0; i < warmupCompleted-1; i++ {
		e.observe(AttemptEvent{Outcome: Ok, Elapsed: 1})
		e.observe(AttemptEvent{Outcome: Abort, Elapsed: 0.1}) // aborts don't warm it
	}
	if !math.IsInf(e.est, 1) {
		t.Fatalf("estimator active before %d completions", warmupCompleted)
	}
	e.observe(AttemptEvent{Outcome: Err, Elapsed: 1})
	if e.est != 1 {
		t.Fatalf("estimate after warmup = %v, want 1", e.est)
	}
	for i := 0; i < updateEvery-1; i++ {
		e.observe(AttemptEvent{Outcome: Ok, Elapsed: 5})
	}
	if e.est != 1 {
		t.Fatalf("estimate refreshed before update_every: %v", e.est)
	}
	for i := 0; i < 200; i++ {
		e.observe(AttemptEvent{Outcome: Ok, Elapsed: 5})
	}
	if e.est != 5 {
		t.Fatalf("estimate after refresh = %v, want 5", e.est)
	}
}

func TestTokenBucket(t *testing.T) {
	p := NewTailQuantileTB(K, 0.95, PolTQ95)
	for i := 0; i < warmupCompleted; i++ {
		p.Observe(AttemptEvent{Outcome: Ok, Elapsed: 0.01 * float64(i+1)})
	}
	if p.Tokens() != 10 {
		t.Fatalf("bucket exceeded its cap: %v", p.Tokens())
	}
	if _, ok := p.Timeout(0, 0); !ok {
		t.Fatal("warm TailQuantileTB with tokens must arm a timer")
	}
	// Aborts censored before every observed duration only shrink the risk
	// set, so the KM p95 stays finite and the bucket alone gates the timer.
	for i := 0; i < 10; i++ {
		p.Observe(AttemptEvent{Outcome: Abort, Elapsed: 0.001})
	}
	if p.Tokens() != 0 {
		t.Fatalf("tokens after 10 aborts = %v, want 0", p.Tokens())
	}
	if _, ok := p.Timeout(0, 0); ok {
		t.Fatal("timer armed with tokens < 1 (must be +Inf)")
	}
	for i := 0; i < 10; i++ {
		p.Observe(AttemptEvent{Outcome: Err, Elapsed: 0.1}) // +0.10 per ok/err
	}
	if math.Abs(p.Tokens()-1) > 1e-9 {
		t.Fatalf("tokens after 10 completions = %v, want 1", p.Tokens())
	}
	if _, ok := p.Timeout(0, 0); !ok {
		t.Fatal("timer not re-armed at 1 token")
	}
}

func TestLuby(t *testing.T) {
	want := []float64{1, 1, 2, 1, 1, 2, 4, 1, 1, 2, 1, 1, 2, 4, 8}
	for i, w := range want {
		if got := luby(i + 1); got != w {
			t.Fatalf("luby(%d) = %v, want %v", i+1, got, w)
		}
	}
	p := NewLubyRestart(K)
	if _, ok := p.Timeout(0, 0); ok {
		t.Fatal("cold LubyRestart armed a timer")
	}
	for i := 0; i < warmupCompleted; i++ {
		p.Observe(AttemptEvent{Outcome: Ok, Elapsed: 0.0004})
	}
	if u := p.Unit(); u != 0.001 {
		t.Fatalf("u0 = %v, want max(0.001, p50) = 0.001", u)
	}
	p = NewLubyRestart(K)
	for i := 0; i < warmupCompleted; i++ {
		p.Observe(AttemptEvent{Outcome: Ok, Elapsed: 0.010 * float64(1+i%2)})
	}
	if u := p.Unit(); u != 0.010 {
		t.Fatalf("u0 = %v, want 1x KM p50 = 0.010", u)
	}
	if tau, _ := p.Timeout(0, 6); tau != 0.040 {
		t.Fatalf("attempt 6 timer = %v, want 4*u0", tau)
	}
}

func TestBrownoutWindows(t *testing.T) {
	ph := Phase{N: 3000, Mu: 0, Tf: Unif{0.010, 0.012}, Ts: Unif{0.010, 0.012}, TOn: 0.002, Rho0: 0.25, Gamma: 0.1}
	clean := Workload{K: K, Phases: []Phase{ph}}
	if r := Run(&clean, newRecorder(), 3); r.MuEc() != 0 {
		t.Fatalf("mu=0 without brownouts produced errors: %v", r.MuEc())
	}
	bo := Workload{K: K, Phases: []Phase{ph}, Brownout: &Brownout{Rate: 0.5, Dur: 0.450}}
	rec := newRecorder()
	r := Run(&bo, rec, 3)
	// Fraction of time in outage ~ 1 - exp(-rate*dur) = 0.20.
	if mu := r.MuEc(); mu < 0.12 || mu > 0.30 {
		t.Fatalf("brownout error rate %.3f, want ~0.20", mu)
	}
	for _, ev := range rec.events {
		if ev.Outcome == Err && ev.Elapsed < 0.010 {
			t.Fatalf("brownout error finished in %v: remaining outage was not added", ev.Elapsed)
		}
	}
	// Window lookup: overlapping windows merge into one outage
	// ([1.0, 1.45) U [1.3, 1.75)), end-exclusive.
	s := &simulator{w: &bo}
	s.boStarts, s.boNext = []float64{1.0, 1.3}, 100
	for _, c := range []struct{ t, end float64 }{{0.9, 0}, {1.0, 1.75}, {1.2, 1.75}, {1.6, 1.75}, {1.75, 0}, {5, 0}} {
		if got := s.outageEnd(c.t); math.Abs(got-c.end) > 1e-12 {
			t.Fatalf("outageEnd(%v) = %v, want %v", c.t, got, c.end)
		}
	}
	// Every policy sees the same outages (CRN).
	a := Run(&bo, NewPolicy(PolNoReset, &Regime{Work: bo}, 9), 9)
	b := Run(&bo, newRecorder(), 9)
	if a.ErrRequests != b.ErrRequests {
		t.Fatalf("brownouts differ across policies: %d vs %d", a.ErrRequests, b.ErrRequests)
	}
}

func TestR7PerReplicaMu(t *testing.T) {
	reg := regime(t, "R7")
	n, errs := make([]int, K), make([]int, K)
	for s := uint64(0); s < 4; s++ {
		rec := newRecorder()
		Run(&reg.Work, rec, BaseSeed+s)
		for _, ev := range rec.events {
			n[ev.Replica]++
			if ev.Outcome == Err {
				errs[ev.Replica]++
			}
		}
	}
	for i := 0; i < K; i++ {
		want := 0.01
		if i < 2 {
			want = 0.85
		}
		got := float64(errs[i]) / float64(n[i])
		if math.Abs(got-want) > 0.03 {
			t.Errorf("replica %d error rate %.3f, want %.2f", i, got, want)
		}
		if f := float64(n[i]) / float64(reg.Work.NReq()*4); math.Abs(f-1.0/K) > 0.02 {
			t.Errorf("replica %d share %.3f, want uniform 1/8", i, f)
		}
	}
}

func TestTelemetryPlumbing(t *testing.T) {
	obs := regime(t, "R5")
	rec := newRecorder()
	Run(&obs.Work, rec, 1)
	if rec.telemetry != len(rec.events) {
		t.Fatalf("observed telemetry: %d calls for %d observations", rec.telemetry, len(rec.events))
	}
	late := 0.0
	for i, g := range rec.gammas {
		if g != 0.65 {
			t.Fatalf("gamma_leak = %v, want 0.65", g)
		}
		if rec.rhos[i] < 0 || rec.rhos[i] > 0.95 {
			t.Fatalf("rho_obs %v outside [0, 0.95]", rec.rhos[i])
		}
		if i >= len(rec.rhos)/2 {
			late += rec.rhos[i]
		}
	}
	if m := late / float64(len(rec.rhos)-len(rec.rhos)/2); math.Abs(m-0.70) > 0.1 {
		t.Fatalf("rolling rho_obs averages %.3f under rho0 0.72", m)
	}
	none := regime(t, "R10")
	rec = newRecorder()
	Run(&none.Work, rec, 1)
	if rec.telemetry != 0 {
		t.Fatalf("telemetry \"none\" delivered %d calls", rec.telemetry)
	}
	// The governor receives gamma_leak: its leak estimate converges to the
	// true 0.65 with telemetry and stays elsewhere without it.
	pObs := NewPolicy(PolBPRG, obs, 1).(*BPRG)
	Run(&obs.Work, pObs, 1)
	if l := pObs.Governor().Snapshot().LeakEst; math.Abs(l-0.65) > 0.02 {
		t.Fatalf("observed leak_est = %v, want ~0.65", l)
	}
	pNone := NewPolicy(PolBPRG, none, 1).(*BPRG)
	Run(&none.Work, pNone, 1)
	if l := pNone.Governor().Snapshot().LeakEst; math.Abs(l-0.65) < 0.02 {
		t.Fatalf("leak_est %v without telemetry suspiciously equals the hidden gamma", l)
	}
}

func TestAdaptiveOutlierBreakerEjects(t *testing.T) {
	p := NewAdaptiveOutlierBreaker(K, 1)
	for i := 0; i < 400; i++ {
		rep := i % K
		d := 0.010
		if rep == 3 {
			d = 0.500
		}
		p.Observe(AttemptEvent{Replica: rep, Outcome: Ok, Elapsed: d})
	}
	if ej := p.Ejected(); len(ej) != 1 || ej[0] != 3 {
		t.Fatalf("ejected %v, want [3]", ej)
	}
	for i := 0; i < 1000; i++ {
		if p.Pick(0, float64(i)/1000) == 3 && i%100 != 0 {
			// 1% probes may reach it; a dense sweep must mostly avoid it.
			continue
		}
	}
	hits := 0
	for i := 0; i < 1000; i++ {
		if p.Pick(0, float64(i)/1000) == 3 {
			hits++
		}
	}
	if hits > 40 {
		t.Fatalf("ejected replica picked %d/1000 times", hits)
	}
	if _, ok := p.Timeout(0, 0); ok {
		t.Fatal("AdaptiveOutlierBreaker must not time out (T_ex = +Inf)")
	}
}

func TestLatOnlyIgnoresErrorDirection(t *testing.T) {
	// Fast errors and slow successes (R2-like): BPRG blocks on Gate 1, the
	// latency-only optimizer restarts.
	reg := regime(t, "R2")
	lo := NewPolicy(PolLatOnly, reg, 2)
	r := Run(&reg.Work, lo, 2)
	if r.AbortRate() < 0.1 {
		t.Fatalf("LatOnlyEmpirical abort rate %.3f on R2: expected it to restart", r.AbortRate())
	}
	b := Run(&reg.Work, NewPolicy(PolBPRG, reg, 2), 2)
	if b.FinalMode != "BLOCKED_INVERSION" || r.MuEc() <= b.MuEc() {
		t.Fatalf("BPRG %s mu %.3f vs LatOnly mu %.3f", b.FinalMode, b.MuEc(), r.MuEc())
	}
}

func TestResultMetrics(t *testing.T) {
	r := Result{Requests: 10, OkRequests: 8, ErrRequests: 2, SumLatency: 4, Attempts: 12, Aborts: 2,
		BusyTime: 30, Window: 10, K: 4}
	if g := r.Gec(); g != 2 {
		t.Fatalf("Gec = %v, want 2", g)
	}
	if mu := r.MuEc(); math.Abs(mu-0.2) > 1e-12 {
		t.Fatalf("MuEc = %v, want 0.2", mu)
	}
	if rho := r.RhoEff(); math.Abs(rho-0.75) > 1e-12 {
		t.Fatalf("RhoEff = %v, want 0.75", rho)
	}
	if a := r.AttemptsPerReq(); math.Abs(a-1.2) > 1e-12 {
		t.Fatalf("AttemptsPerReq = %v, want 1.2", a)
	}
}

func TestStatistics(t *testing.T) {
	if p := 2 * studentTSF(2.228138852, 10); math.Abs(p-0.05) > 1e-6 {
		t.Fatalf("student t p = %v", p)
	}
	if q := tQuantile975(10); math.Abs(q-2.228138852) > 1e-6 {
		t.Fatalf("t_0.975(10) = %v", q)
	}
	if q := tQuantile975(23); math.Abs(q-2.068657610) > 1e-6 {
		t.Fatalf("t_0.975(23) = %v", q)
	}
	if v := regIncBeta(2, 3, 0.4); math.Abs(v-0.5248) > 1e-9 {
		t.Fatalf("I_0.4(2,3) = %v, want 0.5248", v)
	}
	a := []float64{10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21}
	b := make([]float64, len(a))
	for i := range a {
		b[i] = a[i] - 1 - 0.1*float64(i%3)
	}
	c := compare(a, b, "x")
	if c.Wins != len(a) || c.CILow <= 0 || c.TTestP > 1e-6 || c.WilcoxonP > 0.01 {
		t.Fatalf("compare = %+v", c)
	}
	if p := wilcoxonP([]float64{1, -1, 2, -2, 3, -3, 4, -4}); p < 0.9 {
		t.Fatalf("symmetric wilcoxon p = %v", p)
	}
	z := compare([]float64{1, 2, 3}, []float64{1, 2, 3}, "same")
	if z.TTestP != 1 || z.WilcoxonP != 1 || z.MeanDiff != 0 {
		t.Fatalf("identical compare = %+v", z)
	}
}

func TestCanonicalRegimes(t *testing.T) {
	want := map[string]int{
		"R1": 2500, "R2": 2500, "R3": 2500, "R4": 4000, "R5": 2500, "R6": 2500, "R7": 2500, "R8": 2500,
		"R9": 2500, "R10": 2500, "R11": 2500,
		"Adv1": 2000, "Adv2": 2000, "Adv3": 2500, "Adv4": 2500, "Adv5": 2000, "Adv6": 4500, "Adv7": 2000,
	}
	rs := Regimes(true)
	if len(rs) != 18 || len(Regimes(false)) != 11 {
		t.Fatalf("got %d regimes (%d non-adversarial)", len(rs), len(Regimes(false)))
	}
	for _, r := range rs {
		short := r.Name[:strings.Index(r.Name, "_")]
		if n := r.Work.NReq(); n != want[short] {
			t.Errorf("%s: N = %d, want %d", r.Name, n, want[short])
		}
		if len(r.Gates) == 0 {
			t.Errorf("%s has no gates", r.Name)
		}
		if r.Work.K != 8 || r.Adversarial != strings.HasPrefix(r.Name, "Adv") {
			t.Errorf("%s: K %d adversarial %v", r.Name, r.Work.K, r.Adversarial)
		}
		if r.Work.Observed == (short == "R10") {
			t.Errorf("%s: observed telemetry = %v", r.Name, r.Work.Observed)
		}
	}
	if p := regime(t, "R4").Work.Phases; len(p) != 4 || p[3].Rho0 != 0.72 || p[0].Ts.(HExp).M2 != 0.650 {
		t.Errorf("R4 phases wrong: %+v", p)
	}
	if p := regime(t, "Adv7").Work.Phases; len(p) != 10 || p[0].Mu != 0.20 || p[1].Mu != 0.25 {
		t.Errorf("Adv7 must flip every 200 requests between grey (0.20) and inversion (0.25)")
	}
	if reflect.DeepEqual(regime(t, "R5").Work.Phases, regime(t, "R10").Work.Phases) == false {
		t.Error("R10 must be R5 without telemetry")
	}
}

// TestBenchGatesSubset runs a cheap subset end to end; `make simbench`
// runs the canonical 24/12-seed suite.
func TestBenchGatesSubset(t *testing.T) {
	if testing.Short() {
		t.Skip("simulation benchmark")
	}
	rep := Bench(Options{Seeds: 6, Only: []string{"R2", "R3", "Adv5", "Adv6"}})
	if len(rep.Regimes) != 4 {
		t.Fatalf("selected %d regimes, want 4", len(rep.Regimes))
	}
	for _, r := range rep.Regimes {
		wantSeeds := 6
		if r.Adversarial {
			wantSeeds = 3
		}
		if r.Seeds != wantSeeds {
			t.Errorf("%s ran %d seeds, want %d", r.Name, r.Seeds, wantSeeds)
		}
		for _, g := range r.Gates {
			if !g.Pass {
				t.Errorf("%s: gate %q failed: %s", r.Name, g.Desc, g.Detail)
			}
		}
		if len(r.Comparisons) != len(PolicyNames)-1 {
			t.Errorf("%s: %d comparisons", r.Name, len(r.Comparisons))
		}
	}
}

// Every observation carries the attempt's drawn t_on = T_on*U[0.8,1.2]
// (canonical DES); only re-dispatches are delayed by it (first_try_free).
func TestTOnReportedOnEveryAttempt(t *testing.T) {
	r := regime(t, "R3")
	rec := newRecorder()
	Run(&r.Work, rec, 3)
	tOn := r.Work.Phases[0].TOn
	for i, ev := range rec.events {
		if !ev.HasTOn || ev.TOn < 0.8*tOn-1e-12 || ev.TOn > 1.2*tOn+1e-12 {
			t.Fatalf("event %d (attempt %d): HasTOn=%v TOn=%v, want in [%.4f, %.4f]",
				i, ev.Attempt, ev.HasTOn, ev.TOn, 0.8*tOn, 1.2*tOn)
		}
	}
	// NoReset never re-dispatches, so the first attempt starts on arrival:
	// latency equals queueing plus service, never t_on.
	if len(rec.events) == 0 || rec.events[0].Attempt != 0 {
		t.Fatal("expected first-attempt observations")
	}
}

// The rolling utilization window records (time, busyAdded) on completions
// (s_work) and on aborts (worker_end - exec_start if started, else
// gamma*s_work), and rho_obs = min(0.95, sum / (K*max(t - t_oldest, 1e-4))).
func TestRhoWindowCountsAbortedWork(t *testing.T) {
	w := &Workload{K: 2, Phases: []Phase{{Gamma: 0.5}}}
	s := &simulator{w: w, srv: make([]server, 1), marks: make([]workMark, RhoWindow), mHead: -1}
	if _, ok := s.rhoObs(); ok {
		t.Fatal("rho_obs defined before any event")
	}
	req := &request{phase: &w.Phases[0]}

	// Started attempt: started at 0, s_work 1, aborted at 0.4 with gamma
	// 0.5 -> replica busy until 0.4 + 0.5*0.6 = 0.7 -> busyAdded 0.7.
	started := &attempt{req: req, svc: 1, started: true, startAt: 0}
	s.srv[0] = server{busy: true, cur: started, end: 1}
	s.now = 0.4
	s.cancel(started)
	if got := s.marks[s.mHead].busy; math.Abs(got-0.7) > 1e-12 {
		t.Fatalf("started abort busyAdded = %v, want 0.7", got)
	}
	// Single event: dt floors at 1e-4 and rho clamps at 0.95.
	if rho, _ := s.rhoObs(); rho != 0.95 {
		t.Fatalf("single-event rho_obs = %v, want 0.95", rho)
	}
	// Queued attempt: never started, s_work 2 -> ghost of gamma*2 = 1.
	s.now = 10.4
	s.cancel(&attempt{req: req, svc: 2})
	if got := s.marks[s.mHead].busy; math.Abs(got-1) > 1e-12 {
		t.Fatalf("queued abort busyAdded = %v, want 1", got)
	}
	// Completion adds s_work: (0.7 + 1 + 0.3) / (2 * (10.4 - 0.4)) = 0.1.
	s.markWork(0.3)
	if rho, _ := s.rhoObs(); math.Abs(rho-0.1) > 1e-12 {
		t.Fatalf("rho_obs = %v, want 0.1", rho)
	}
	// The window keeps only the last RhoWindow events.
	for i := 0; i < RhoWindow; i++ {
		s.now = 20 + float64(i)
		s.markWork(0.02)
	}
	if want := 0.02 * RhoWindow; math.Abs(s.markSum-want) > 1e-9 || s.mCount != RhoWindow {
		t.Fatalf("window sum %v count %d, want %v %d", s.markSum, s.mCount, want, RhoWindow)
	}
}
