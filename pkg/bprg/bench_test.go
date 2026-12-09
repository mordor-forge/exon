package bprg

import "testing"

func warmGovernor(b *testing.B, cfg Config) *Governor {
	b.Helper()
	g, err := NewGovernor(cfg)
	if err != nil {
		b.Fatal(err)
	}
	r := NewDeterministicRng(42)
	for i := 0; i < 2000; i++ {
		obs := Observation{Outcome: OutcomeOk, DurationSecs: 0.012 + 0.01*r.Float64(),
			HasTOn: true, TOnSecs: 0.002, HasRho0: true, Rho0: 0.3, HasGammaLeak: true, GammaLeak: 0.1}
		if r.Float64() < 0.2 {
			obs.Outcome, obs.DurationSecs = OutcomeErr, 0.45+0.1*r.Float64()
		}
		_ = g.Observe(obs)
	}
	return g
}

// BenchmarkGovernorObserve measures the non-recompute Observe path.
func BenchmarkGovernorObserve(b *testing.B) {
	cfg := DefaultConfig()
	g := warmGovernor(b, cfg)
	g.cfg.NWarmup = ^uint64(0) // suppress periodic recompute
	obs := Observation{Outcome: OutcomeOk, DurationSecs: 0.015, HasTOn: true, TOnSecs: 0.002,
		HasRho0: true, Rho0: 0.3, HasGammaLeak: true, GammaLeak: 0.1}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		obs.DurationSecs = 0.010 + float64(i&63)*0.001
		_ = g.Observe(obs)
	}
}

// BenchmarkGovernorObserveAmortized includes the recompute every 16 events.
func BenchmarkGovernorObserveAmortized(b *testing.B) {
	g := warmGovernor(b, DefaultConfig())
	obs := Observation{Outcome: OutcomeOk, DurationSecs: 0.015}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		obs.Outcome = Outcome(btoi(i%5 == 0))
		obs.DurationSecs = 0.010 + float64(i&63)*0.001
		_ = g.Observe(obs)
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func BenchmarkGovernorRecompute(b *testing.B) {
	g := warmGovernor(b, DefaultConfig())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g.recompute()
	}
}

func BenchmarkHandleSampleTimeout(b *testing.B) {
	h, err := NewGovernorHandle(DefaultConfig(), nil, 1)
	if err != nil {
		b.Fatal(err)
	}
	h.ForceActiveTau(0.05)
	b.ReportAllocs()
	b.ResetTimer()
	var sink float64
	for i := 0; i < b.N; i++ {
		v, _ := h.SampleTimeoutSecs(0)
		sink += v
	}
	_ = sink
}

func BenchmarkHandleSampleTimeoutParallel(b *testing.B) {
	h, _ := NewGovernorHandle(DefaultConfig(), nil, 1)
	h.ForceActiveTau(0.05)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			h.SampleTimeoutSecs(0)
		}
	})
}

func BenchmarkHandleObserve(b *testing.B) {
	h, _ := NewGovernorHandle(DefaultConfig(), nil, 1)
	obs := Observation{Outcome: OutcomeOk, DurationSecs: 0.015}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = h.Observe(obs)
	}
}
