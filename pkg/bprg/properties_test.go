package bprg

import (
	"errors"
	"math"
	"sync"
	"testing"
	"unsafe"
)

const propCases = 1000

// rnd is a tiny deterministic generator for property cases.
type rnd struct{ r *DeterministicRng }

func newRnd(seed uint64) rnd               { return rnd{NewDeterministicRng(seed)} }
func (r rnd) u() float64                   { return r.r.Float64() }
func (r rnd) in(lo, hi float64) float64    { return lo + (hi-lo)*r.r.Float64() }
func (r rnd) logIn(lo, hi float64) float64 { return math.Exp(r.in(math.Log(lo), math.Log(hi))) }
func approx(a, b, tol float64) bool        { return math.Abs(a-b) <= tol }
func muEc(mu, ss, sf float64) float64      { return mu * ss / (mu*ss + (1-mu)*sf) }
func sign(x float64) int {
	switch {
	case x > 0:
		return 1
	case x < 0:
		return -1
	}
	return 0
}

// Invariant 1: Eq. 9 <=> Eq. S20 polynomial identity and sign equivalence.
func TestPropEq9S20PolynomialIdentity(t *testing.T) {
	r := newRnd(1)
	for k := 0; k < propCases; k++ {
		mu := r.in(0.01, 0.99)
		ts := r.logIn(1e-3, 10)
		tf := r.logIn(1e-4, 10)
		cvs := r.in(0, 6)
		cvf := r.in(0, 6)
		ts2 := ts * ts * (1 + cvs)
		tf2 := tf * tf * (1 + cvf)
		ton := r.logIn(1e-5, 1)
		tmix := mu*ts + (1-mu)*tf
		tmix2 := mu*ts2 + (1-mu)*tf2
		cvmix := (tmix2 - tmix*tmix) / (tmix * tmix)
		dSep := cvmix - (1 + 2*ton/tmix)
		rhs := (mu*ts2 + (1-mu)*tf2) - 2*tmix*(ton+tmix)
		// Eq. 9 margin written in the stall-normalized form.
		dEq9 := (mu*ts2+(1-mu)*tf2)/(mu*ts*ts) - 2*tmix*(ton+tmix)/(mu*ts*ts)
		lhsSep := tmix * tmix * dSep
		lhsEq9 := mu * ts * ts * dEq9
		scale := math.Max(math.Abs(tmix2), 2*tmix*(ton+tmix))
		tol := scale*1e-10 + 1e-12
		if !approx(lhsSep, rhs, tol) || !approx(lhsEq9, rhs, tol) {
			t.Fatalf("case %d: identity broken sep=%g eq9=%g rhs=%g", k, lhsSep, lhsEq9, rhs)
		}
		if math.Abs(rhs) > tol && sign(dSep) != sign(dEq9) {
			t.Fatalf("case %d: sign mismatch dSep=%g dEq9=%g", k, dSep, dEq9)
		}
	}
}

// Invariant 2: strong-stall sub-unity variance law.
func TestPropStrongStallSubUnityReversal(t *testing.T) {
	r := newRnd(2)
	for k := 0; k < propCases; k++ {
		mu := r.in(0.01, 0.99)
		ts := r.logIn(1e-3, 10)
		cvs := r.in(0, 4)
		if k%2 == 0 {
			cvs = 0
			mu = r.in(0.01, 0.499)
		}
		// T_f, T_on -> 0: mixture = mu*T_s + (1-mu)*0.
		tmix := mu * ts
		tmix2 := mu * ts * ts * (1 + cvs)
		cvmix := (tmix2 - tmix*tmix) / (tmix * tmix)
		want := (cvs + 1 - mu) / mu
		if !approx(cvmix, want, 1e-9*math.Max(1, want)) {
			t.Fatalf("case %d: cvmix=%g want=%g", k, cvmix, want)
		}
		if (cvmix > 1) != (cvs > 2*mu-1) && math.Abs(cvs-(2*mu-1)) > 1e-12 {
			t.Fatalf("case %d: law violated mu=%g cvs=%g cvmix=%g", k, mu, cvs, cvmix)
		}
		if cvs == 0 && mu < 0.5 && !(cvmix > 1) {
			t.Fatalf("case %d: reversal not observed", k)
		}
	}
}

// Invariant 3: universal arbitrary-timer error guard.
func TestPropRenewalErrorGuardAndInversion(t *testing.T) {
	r := newRnd(3)
	for k := 0; k < propCases; k++ {
		mu := r.in(0.001, 0.999)
		sf := r.in(1e-3, 1)
		ss := r.in(1e-3, 1)
		if k%4 == 0 {
			ss = sf
		}
		m := muEc(mu, ss, sf)
		switch {
		case ss < sf && !(m < mu):
			t.Fatalf("case %d: S_s<S_f but mu_ec=%g >= mu=%g", k, m, mu)
		case ss == sf && !approx(m, mu, 1e-15):
			t.Fatalf("case %d: S_s==S_f but mu_ec=%g != mu=%g", k, m, mu)
		case sf < ss && !(m > mu):
			t.Fatalf("case %d: inversion S_f<S_s but mu_ec=%g <= mu=%g", k, m, mu)
		}
	}
}

// discreteCutoff evaluates finish probability and E[min(T, tau)] for a
// discrete distribution at a deterministic cutoff.
func discreteCutoff(p, x []float64, tau float64) (s, e float64) {
	for i := range p {
		if x[i] <= tau {
			s += p[i]
			e += p[i] * x[i]
		} else {
			e += p[i] * tau
		}
	}
	return s, e
}

func randomDiscrete(r rnd, n int, lo, hi float64) (p, x []float64) {
	p = make([]float64, n)
	x = make([]float64, n)
	tot := 0.0
	for i := range p {
		p[i] = r.in(0.01, 1)
		x[i] = r.logIn(lo, hi)
		tot += p[i]
	}
	for i := range p {
		p[i] /= tot
	}
	return p, x
}

func mean(p, x []float64) float64 {
	m := 0.0
	for i := range p {
		m += p[i] * x[i]
	}
	return m
}

// Invariant 4: exact P_fin cancellation and joint dominance.
func TestPropGoodputCancellationDominance(t *testing.T) {
	r := newRnd(4)
	dominanceSeen := 0
	for k := 0; k < propCases; k++ {
		for _, ftf := range []bool{true, false} {
			mu := r.in(0.01, 0.9)
			pf, xf := randomDiscrete(r, 6, 1e-3, 0.1)
			ps, xs := randomDiscrete(r, 6, 1e-3, 5)
			ton := r.logIn(1e-5, 0.05)
			tau := r.logIn(1e-3, 3)
			sf, ef := discreteCutoff(pf, xf, tau)
			ss, es := discreteCutoff(ps, xs, tau)
			pFin := mu*ss + (1-mu)*sf
			if pFin < 1e-6 {
				continue
			}
			var nNum, t0 float64
			if ftf {
				nNum = (1-pFin)*ton + mu*es + (1-mu)*ef
				t0 = mu*mean(ps, xs) + (1-mu)*mean(pf, xf)
			} else {
				nNum = ton + mu*es + (1-mu)*ef
				t0 = ton + mu*mean(ps, xs) + (1-mu)*mean(pf, xf)
			}
			tec := nNum / pFin
			m := muEc(mu, ss, sf)
			gec := (1 - m) / tec
			gClosed := (1 - mu) * sf / nNum
			if !approx(gec, gClosed, 1e-12*math.Max(1, gClosed)) {
				t.Fatalf("case %d: G_ec=%g closed=%g", k, gec, gClosed)
			}
			if ss < sf && tec < t0 {
				dominanceSeen++
				g0 := (1 - mu) / t0
				if !(m < mu) || !(gec > g0) {
					t.Fatalf("case %d: joint dominance violated mu_ec=%g mu=%g G=%g G0=%g", k, m, mu, gec, g0)
				}
			}
		}
	}
	if dominanceSeen == 0 {
		t.Fatal("no dominance cases generated")
	}
}

// hyperExp evaluates S = P(T < X) and E = E[min(T, X)] for T a weighted
// mixture of exponentials and X ~ Exp(kex).
func hyperExp(w, k []float64, kex float64) (s, e float64) {
	for i := range w {
		s += w[i] * k[i] / (k[i] + kex)
		e += w[i] / (k[i] + kex)
	}
	return s, e
}

// Invariant 5: finite-rate hyper-exponential dominance + canonical witness.
func TestPropHyperExpFiniteKexAndWitness(t *testing.T) {
	mu, ton, kf, w1, ks1, ks2, kex := 3.0/5, 1.0/100, 10.0, 9.0/10, 10.0, 1.0/10, 1.0/2
	sf, ef := hyperExp([]float64{1}, []float64{kf}, kex)
	ss, es := hyperExp([]float64{w1, 1 - w1}, []float64{ks1, ks2}, kex)
	m := muEc(mu, ss, sf)
	pFin := mu*ss + (1-mu)*sf
	tec := (ton + mu*es + (1-mu)*ef) / pFin
	t0 := ton + mu*(w1/ks1+(1-w1)/ks2) + (1-mu)/kf
	if !approx(m, 1101.0/1901, 1e-12) || !approx(tec, 419.0/1901, 1e-12) || !approx(t0, 704.0/1000, 1e-12) {
		t.Fatalf("witness mismatch mu_ec=%.15g T_ec=%.15g T0=%.15g", m, tec, t0)
	}
	if !(m < mu) || !(tec < t0) {
		t.Fatal("witness does not dominate")
	}
	r := newRnd(5)
	for c := 0; c < propCases; c++ {
		kf := r.logIn(0.1, 100)
		ks1 := r.in(0.01, 1) * kf
		ks2 := r.in(0.001, 0.999) * ks1
		w1 := r.in(0, 1)
		mu := r.in(0.01, 0.99)
		kex := r.logIn(1e-3, 1e3)
		sf, _ := hyperExp([]float64{1}, []float64{kf}, kex)
		ss, _ := hyperExp([]float64{w1, 1 - w1}, []float64{ks1, ks2}, kex)
		if !(ss < sf) || !(muEc(mu, ss, sf) < mu) {
			t.Fatalf("case %d: dominance violated kf=%g ks1=%g ks2=%g kex=%g", c, kf, ks1, ks2, kex)
		}
	}
}

// Invariant 6: P-Delta pole margin.
func TestPropPDeltaPoleMargin(t *testing.T) {
	r := newRnd(6)
	for k := 0; k <= propCases; k++ {
		rho := 0.8 * float64(k) / propCases
		if k%2 == 1 {
			rho = r.in(0, 0.8)
		}
		daf := 1 / (1 - rho)
		if 1-rho < 0.2-1e-15 || daf < 1 || daf > 5+1e-12 {
			t.Fatalf("rho=%g margin=%g daf=%g", rho, 1-rho, daf)
		}
	}
}

// randomTrace feeds a governor a randomized multi-regime trace and calls
// check after every recompute boundary.
func randomTrace(t *testing.T, seed uint64, cfg Config, n int, check func(g *Governor)) {
	t.Helper()
	g, err := NewGovernor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := newRnd(seed)
	mu := r.in(0, 0.6)
	tf := r.logIn(2e-3, 0.2)
	ts := r.logIn(2e-3, 2)
	rho := r.in(0, 0.95)
	leak := r.in(0, 1)
	useTel := r.u() < 0.5
	for i := 0; i < n; i++ {
		if i%200 == 0 && r.u() < 0.5 {
			mu, tf, ts, rho = r.in(0, 0.6), r.logIn(2e-3, 0.2), r.logIn(2e-3, 2), r.in(0, 0.95)
		}
		obs := Observation{Outcome: OutcomeOk, DurationSecs: tf * r.logIn(0.5, 2)}
		switch u := r.u(); {
		case u < mu:
			obs.Outcome = OutcomeErr
			obs.DurationSecs = ts * r.logIn(0.3, 3)
		case u < mu+0.05:
			obs.Outcome = OutcomeAbort
			obs.DurationSecs = r.logIn(1e-3, 1)
		}
		if useTel {
			obs.HasRho0, obs.Rho0, obs.RhoIsEffective = true, rho, r.u() < 0.3
			obs.HasGammaLeak, obs.GammaLeak = true, leak
			obs.HasTOn, obs.TOnSecs = true, r.logIn(1e-4, 0.05)
		}
		if err := g.Observe(obs); err != nil {
			t.Fatal(err)
		}
		if g.events >= cfg.NWarmup && g.events%cfg.UpdateEvery == 0 {
			check(g)
		}
	}
}

// Invariant 7 (+8): closed-loop load and accuracy safety.
func TestPropClosedLoopLoadAndAccuracySafety(t *testing.T) {
	activeSeen := 0
	for seed := uint64(0); seed < propCases; seed++ {
		cfg := DefaultConfig()
		randomTrace(t, 1000+seed, cfg, 400, func(g *Governor) {
			if math.IsInf(g.activeTau, 0) {
				return
			}
			activeSeen++
			s := g.Snapshot()
			if s.PredRhoEff > cfg.RhoCrit+1e-12 {
				t.Fatalf("seed %d: active tau with PredRhoEff=%g > RhoCrit", seed, s.PredRhoEff)
			}
			if s.PredAWork <= 1 && s.PredRhoEff > s.RhoEst+1e-9 && !g.rhoIsEffSeen {
				t.Fatalf("seed %d: A_work=%g<=1 but rho_eff=%g > rho0=%g", seed, s.PredAWork, s.PredRhoEff, s.RhoEst)
			}
			errTot := 0.0
			for _, v := range g.errMass {
				errTot += v
			}
			hasErr := s.MuHat > cfg.Eps
			if s.MuHat > cfg.MuMin && errTot >= 3 && hasErr {
				if s.PredMuEc > s.MuHat+1e-9 {
					t.Fatalf("seed %d: PredMuEc=%g > MuHat=%g", seed, s.PredMuEc, s.MuHat)
				}
				// Invariant 8: grace-shifted excess-life non-inversion at tau*.
				j := g.tables.BinIndex(g.activeTau)
				rf, rs := 0.0, 0.0
				for i := j + 1; i < cfg.NBins; i++ {
					rf += g.pfN[i] * (g.tables.mids[i] - g.activeTau)
					rs += g.psN[i] * (g.tables.mids[i] - g.activeTau)
				}
				if rs < rf-1e-12 {
					t.Fatalf("seed %d: excess-life inversion R_s=%g < R_f=%g", seed, rs, rf)
				}
			}
		})
	}
	if activeSeen == 0 {
		t.Fatal("no active-timer states generated")
	}
}

func TestLoadGuardDAFMonotone(t *testing.T) {
	r := newRnd(7)
	for k := 0; k < propCases; k++ {
		rho0 := r.in(0, 0.95)
		a := r.in(0, 1)
		rhoEff := rho0 * a
		if rhoEff > rho0 || 1/(1-rhoEff) > 1/(1-rho0) {
			t.Fatalf("contraction violated rho0=%g a=%g", rho0, a)
		}
	}
}

func FuzzGovernorObserve(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Add([]byte{255, 254, 253, 0, 0, 0, 128, 64})
	specials := []float64{math.NaN(), math.Inf(1), math.Inf(-1), -1, 0, 1e6, 1e-9, 0.05, 0.5, 30}
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg := DefaultConfig()
		cfg.NWarmup = 4
		cfg.UpdateEvery = 2
		g, err := NewGovernor(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i+1 < len(data); i += 2 {
			var d float64
			if data[i]&1 == 1 {
				d = specials[int(data[i]>>1)%len(specials)]
			} else {
				d = math.Pow(10, float64(data[i])/32-5)
			}
			obs := Observation{Outcome: Outcome(data[i+1] % 3), DurationSecs: d}
			if data[i+1]&4 != 0 {
				obs.HasRho0, obs.Rho0, obs.RhoIsEffective = true, specials[int(data[i+1]>>3)%len(specials)], data[i+1]&8 != 0
				obs.HasTOn, obs.TOnSecs = true, specials[int(data[i+1]>>4)%len(specials)]
				obs.HasGammaLeak, obs.GammaLeak = true, specials[int(data[i+1]>>2)%len(specials)]
			}
			before := g.Snapshot()
			err := g.Observe(obs)
			if math.IsNaN(d) || math.IsInf(d, 0) {
				if !errors.Is(err, ErrNonFiniteDuration) || g.Snapshot() != before {
					t.Fatalf("non-finite duration mutated state or wrong error: %v", err)
				}
			}
			s := g.Snapshot()
			for _, v := range []float64{s.ActiveTauSecs, s.MuHat, s.TFHatSecs, s.TSHatSecs, s.TMixHatSecs, s.CVMix2Hat,
				s.DeltaSep, s.TOnEstSecs, s.RhoEst, s.LeakEst, s.PredMuEc, s.PredTEcSecs, s.PredRhoEff, s.PredGEc, s.PredAWork} {
				if math.IsNaN(v) {
					t.Fatalf("NaN in snapshot %+v", s)
				}
			}
			if !(s.ActiveTauSecs > 0) {
				t.Fatalf("ActiveTau not positive: %g", s.ActiveTauSecs)
			}
		}
	})
}

func TestConcurrentHandleRegistryRace(t *testing.T) {
	reg := NewPartitionedRegistry(0)
	cfg := DefaultConfig()
	const workers = 16
	const perWorker = 100000 / workers
	var wg sync.WaitGroup
	keys := []string{"ns/a/0", "ns/b/0", "ns/c/rule"}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			rng := NewDeterministicRng(uint64(w))
			for i := 0; i < perWorker; i++ {
				h, err := reg.GetOrCreate(keys[i%len(keys)], cfg)
				if err != nil {
					t.Error(err)
					return
				}
				switch i % 4 {
				case 0, 1:
					h.SampleTimeoutSecs(i % cfg.MaxAttempts)
				case 2:
					oc := OutcomeOk
					if rng.Float64() < 0.2 {
						oc = OutcomeErr
					}
					_ = h.Observe(Observation{Outcome: oc, DurationSecs: 0.01 + rng.Float64()*0.5})
				case 3:
					_ = h.Snapshot()
				}
			}
		}(w)
	}
	wg.Wait()
	if reg.Len() != len(keys) {
		t.Fatalf("registry has %d keys", reg.Len())
	}
}

func TestRegistryPreservesHandleUntilConfigChanges(t *testing.T) {
	reg := NewPartitionedRegistry(2)
	cfg := DefaultConfig()
	h1, _ := reg.GetOrCreate("a", cfg)
	_ = h1.Observe(Observation{Outcome: OutcomeOk, DurationSecs: 0.01})
	h2, _ := reg.GetOrCreate("a", cfg)
	if h1 != h2 || h2.Events() != 1 {
		t.Fatal("handle not preserved")
	}
	cfg2 := cfg
	cfg2.RhoCrit = 0.7
	h3, _ := reg.GetOrCreate("a", cfg2)
	if h3 == h1 || h3.Events() != 0 {
		t.Fatal("config change should rebuild handle")
	}
	if _, err := reg.GetOrCreate("b", cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.GetOrCreate("c", cfg); !errors.Is(err, ErrRegistryFull) {
		t.Fatalf("expected ErrRegistryFull, got %v", err)
	}
	if n := reg.Retain(map[string]struct{}{"a": {}}); n != 1 || reg.Len() != 1 {
		t.Fatalf("retain evicted %d, len %d", n, reg.Len())
	}
	if reg.TablesFor(cfg) != reg.TablesFor(cfg2) {
		t.Fatal("tables should be shared when only non-table fields differ")
	}
}

func TestConfigValidate(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(*Config){
		func(c *Config) { c.NBins = 3 },
		func(c *Config) { c.NBins = 257 },
		func(c *Config) { c.TMin = math.NaN() },
		func(c *Config) { c.Growth = 1 },
		func(c *Config) { c.Alpha = 1 },
		func(c *Config) { c.RhoCrit = 0.06 },
		func(c *Config) { c.RhoCrit = math.Inf(1) },
		func(c *Config) { c.EpsilonP, c.EpsilonFull = 0.7, 0.4 },
		func(c *Config) { c.TMax = c.TMin / 2 },
		func(c *Config) { c.JitterHigh = c.JitterLow - 0.1 },
		func(c *Config) { c.MaxAttempts = 0 },
		func(c *Config) { c.Eps = 0.1 },
		func(c *Config) { c.Growth, c.NBins = 1e10, 256 },
	}
	for i, mut := range bad {
		c := DefaultConfig()
		mut(&c)
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("case %d: expected ErrInvalidConfig, got %v", i, err)
		}
	}
}

func TestObserveEdgeCases(t *testing.T) {
	g, _ := NewGovernor(DefaultConfig())
	before := *g
	okBefore := append([]float64(nil), g.okMass...)
	for _, d := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if err := g.Observe(Observation{DurationSecs: d}); !errors.Is(err, ErrNonFiniteDuration) {
			t.Fatalf("expected ErrNonFiniteDuration for %g", d)
		}
	}
	if g.Snapshot() != before.Snapshot() || g.massScale != before.massScale {
		t.Fatal("non-finite observation mutated state")
	}
	for i := range okBefore {
		if g.okMass[i] != okBefore[i] {
			t.Fatal("bins mutated")
		}
	}
	_ = g.Observe(Observation{Outcome: OutcomeOk, DurationSecs: -5, HasTOn: true, TOnSecs: math.NaN(),
		HasRho0: true, Rho0: math.Inf(1), HasGammaLeak: true, GammaLeak: math.NaN()})
	if g.okMass[0] == 0 {
		t.Fatal("negative duration should land in bin 0")
	}
	s := g.Snapshot()
	if s.TOnEstSecs != DefaultConfig().DefaultTOn || s.LeakEst != DefaultConfig().DefaultLeakPrior {
		t.Fatal("non-finite telemetry poisoned EWMAs")
	}
	// Force massScale underflow path.
	cfg := DefaultConfig()
	cfg.Alpha = 0.9
	g2, _ := NewGovernor(cfg)
	for i := 0; i < 200; i++ {
		_ = g2.Observe(Observation{Outcome: OutcomeOk, DurationSecs: 0.01})
		if g2.massScale < 1e-100 || math.IsInf(g2.okMass[g2.tables.BinIndex(0.01)], 0) {
			t.Fatal("massScale not flushed")
		}
	}
}

func TestBinIndex(t *testing.T) {
	tb := NewBinTables(DefaultConfig())
	cases := map[float64]int{-1: 0, 0: 0, 0.001: 0, 0.00100001: 1, 0.00135: 1, 1e9: 31}
	for d, want := range cases {
		if got := tb.BinIndex(d); got != want {
			t.Errorf("BinIndex(%g)=%d want %d", d, got, want)
		}
	}
	for j := 0; j < tb.NBins(); j++ {
		if tb.BinIndex(tb.Edge(j)) != j {
			t.Errorf("edge %d not in own bin", j)
		}
	}
}

func TestSampleTimeoutBranches(t *testing.T) {
	g, _ := NewGovernor(DefaultConfig())
	if _, ok := g.SampleTimeout(0, &ScriptedRng{Values: []float64{0.5}}); ok {
		t.Fatal("dormant governor must not bound attempts")
	}
	g.ForceActiveTau(0.05)
	deep, _ := g.SampleTimeout(0, &ScriptedRng{Values: []float64{0.004 - 1e-15}})
	exp, _ := g.SampleTimeout(0, &ScriptedRng{Values: []float64{0.004 + 0.08*0.5}})
	jit, _ := g.SampleTimeout(0, &ScriptedRng{Values: []float64{0.084 + 0.916*0.5}})
	if !approx(deep, 7.5, 1e-6) || !approx(exp, 0.05+0.05*math.Ln2, 1e-12) || !approx(jit, 0.05, 1e-12) {
		t.Fatalf("branches deep=%g exp=%g jit=%g", deep, exp, jit)
	}
	if _, ok := g.SampleTimeout(15, &ScriptedRng{Values: []float64{0.5}}); ok {
		t.Fatal("final attempt must be unbounded")
	}
}

func TestMemoryBudget(t *testing.T) {
	g, _ := NewGovernor(DefaultConfig())
	owned := unsafe.Sizeof(Governor{}) + uintptr(cap(g.okMass)+cap(g.errMass)+cap(g.abortMass)+cap(g.pfN)+cap(g.psN))*8
	t.Logf("governor mutable state at B=32: %d bytes (struct %d)", owned, unsafe.Sizeof(Governor{}))
	if owned > 2560 {
		t.Fatalf("mutable state %d bytes exceeds 2560", owned)
	}
}
