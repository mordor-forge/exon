package sim

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func lightWorkload() *Workload {
	return &Workload{K: 4, Lambda: constRate(20), LambdaMax: 20, Duration: 120, Warmup: 10,
		Sample: greyFailure(0.020, 0.25, 0.10, 1.0, 0.4, 0.02, 0.020), TOn: 0.005, Leak: 0.15,
		HasTelemetry: true, PollEvery: 5}
}

func testRegime(w *Workload) *Regime { return &Regime{Name: "T", Work: *w, LeakPrior: 0.15} }

func TestRunDeterministic(t *testing.T) {
	w := lightWorkload()
	reg := testRegime(w)
	for _, name := range []string{PolBPRG, PolNoReset, PolTQ95, PolHedge} {
		a := Run(w, NewPolicy(name, reg, 7), 7)
		b := Run(w, NewPolicy(name, reg, 7), 7)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("%s: same seed produced different results:\n%+v\n%+v", name, a, b)
		}
		c := Run(w, NewPolicy(name, reg, 8), 8)
		if reflect.DeepEqual(a, c) {
			t.Fatalf("%s: different seeds produced identical results", name)
		}
	}
}

// TestCRNPairing: every policy sees the same arrival stream and the same
// first-attempt draws, so a policy that never resets reproduces NoReset
// exactly.
func TestCRNPairing(t *testing.T) {
	w := lightWorkload()
	reg := testRegime(w)
	base := Run(w, NewPolicy(PolNoReset, reg, 11), 11)
	for _, name := range PolicyNames {
		r := Run(w, NewPolicy(name, reg, 11), 11)
		if r.Requests != base.Requests {
			t.Fatalf("%s: measured requests %d != NoReset %d", name, r.Requests, base.Requests)
		}
	}
	// LatOnlyEmpirical stays dormant on a light-tailed, high-overhead
	// workload; its run must match NoReset bit for bit.
	lt := &Workload{K: 4, Lambda: constRate(20), LambdaMax: 20, Duration: 120, Warmup: 10,
		Sample: greyFailure(0.050, 0.2, 0, 0, 0, 0.01, 0.050), TOn: 0.030, Leak: 0.15}
	ltReg := testRegime(lt)
	a := Run(lt, NewPolicy(PolNoReset, ltReg, 3), 3)
	b := Run(lt, NewPolicy(PolBPRG, ltReg, 3), 3)
	if a.Gec() != b.Gec() || a.MuEc() != b.MuEc() || b.Attempts != b.Requests {
		t.Fatalf("dormant BPRG diverged from NoReset: G %v vs %v, attempts %d, requests %d",
			b.Gec(), a.Gec(), b.Attempts, b.Requests)
	}
}

func TestRequestUniformSharedAcrossAttempts(t *testing.T) {
	seen := map[uint64]float64{}
	var bad int
	w := lightWorkload()
	w.Sample = func(r *Rand, _ int, _ float64) (float64, bool) {
		u := r.RequestUniform()
		if u < 0 || u >= 1 {
			bad++
		}
		// Key by the value itself: attempts of one request share it,
		// distinct requests almost surely differ.
		seen[math.Float64bits(u)]++
		return r.LogNormal(0.02, 1.5), true
	}
	reg := testRegime(w)
	res := Run(w, NewPolicy(PolTQ90, reg, 5), 5)
	if bad > 0 {
		t.Fatalf("%d request uniforms outside [0,1)", bad)
	}
	if res.Attempts <= res.Requests {
		t.Fatalf("expected retries to exercise sharing, attempts %d requests %d", res.Attempts, res.Requests)
	}
	// Distinct uniforms must not exceed the number of requests generated
	// (warmup included), i.e. retries reuse their request's value.
	reqs := 0
	for range seen {
		reqs++
	}
	total := 0.0
	for _, n := range seen {
		total += n
	}
	if float64(reqs) >= total {
		t.Fatalf("no attempt reused its request uniform (%d distinct of %.0f draws)", reqs, total)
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
	// Two-sided p for t=2.228, df=10 is 0.05.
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
	// All-positive differences: Wilcoxon (normal approx) is small, t-test
	// tiny, CI excludes zero.
	a := []float64{10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21}
	b := make([]float64, len(a))
	for i := range a {
		b[i] = a[i] - 1 - 0.1*float64(i%3)
	}
	c := compare(a, b, "x")
	if c.Wins != len(a) || c.CILow <= 0 || c.TTestP > 1e-6 || c.WilcoxonP > 0.01 {
		t.Fatalf("compare = %+v", c)
	}
	// Symmetric differences: nothing significant.
	d := []float64{1, -1, 2, -2, 3, -3, 4, -4}
	if p := wilcoxonP(d); p < 0.9 {
		t.Fatalf("symmetric wilcoxon p = %v", p)
	}
	z := compare([]float64{1, 2, 3}, []float64{1, 2, 3}, "same")
	if z.TTestP != 1 || z.WilcoxonP != 1 || z.MeanDiff != 0 {
		t.Fatalf("identical compare = %+v", z)
	}
}

func TestRegimesHaveGates(t *testing.T) {
	rs := Regimes(true)
	var n, adv int
	for _, r := range rs {
		if len(r.Gates) == 0 {
			t.Errorf("%s has no gates", r.Name)
		}
		if r.Work.K != 8 {
			t.Errorf("%s: K = %d, want 8", r.Name, r.Work.K)
		}
		if r.Adversarial {
			adv++
			if !strings.HasPrefix(r.Name, "Adv") {
				t.Errorf("adversarial regime %s not named Adv*", r.Name)
			}
		} else {
			n++
		}
	}
	if n != 11 || adv != 7 {
		t.Fatalf("got %d regimes and %d adversarial, want 11 and 7", n, adv)
	}
	if len(Regimes(false)) != 11 {
		t.Fatalf("Regimes(false) must exclude adversarial workloads")
	}
}

// TestBenchGatesSubset runs a cheap subset end to end at a reduced seed
// count; `make simbench` runs the full 24-seed suite.
func TestBenchGatesSubset(t *testing.T) {
	if testing.Short() {
		t.Skip("simulation benchmark")
	}
	rep := Bench(Options{Seeds: 6, Only: []string{"R3", "R6", "R7", "Adv6"}})
	if len(rep.Regimes) != 4 {
		t.Fatalf("selected %d regimes, want 4", len(rep.Regimes))
	}
	for _, r := range rep.Regimes {
		for _, g := range r.Gates {
			if !g.Pass {
				t.Errorf("%s: gate %q failed: %s", r.Name, g.Desc, g.Detail)
			}
		}
		if len(r.Comparisons) != len(PolicyNames)-1 {
			t.Errorf("%s: %d comparisons", r.Name, len(r.Comparisons))
		}
	}
	if !rep.Pass {
		t.Fatal("report not passing")
	}
}
