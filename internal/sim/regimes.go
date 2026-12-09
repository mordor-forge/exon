package sim

// Regime is a named canonical workload plus its acceptance gates
// (docs/spec/ACCEPTANCE_TESTS.md Tier 5).
type Regime struct {
	Name        string
	Adversarial bool
	Desc        string
	Work        Workload
	Gates       []Gate
}

// K is the replica-pool size of every canonical regime.
const K = 8

// one builds a single-phase observed workload.
func one(n int, mu float64, tf, ts Dist, tOn, rho0, gamma float64) Workload {
	return Workload{K: K, Observed: true, Phases: []Phase{{N: n, Mu: mu, Tf: tf, Ts: ts, TOn: tOn, Rho0: rho0, Gamma: gamma}}}
}

func r1Phase(n int, m2 float64) Phase {
	return Phase{N: n, Mu: 0.20, Tf: LN{0.020, 0.35}, Ts: HExp{0.025, 0.40, 0.045, m2}, TOn: 0.002, Rho0: 0.25, Gamma: 0.05}
}

func r2Phase(n int) Phase {
	return Phase{N: n, Mu: 0.32, Tf: LN{0.085, 0.75}, Ts: LN{0.007, 0.35}, TOn: 0.002, Rho0: 0.25, Gamma: 0.05}
}

func r3Phase(n int) Phase {
	return Phase{N: n, Mu: 0.10, Tf: Erlang{8, 0.020}, Ts: Erlang{4, 0.100}, TOn: 0.085, Rho0: 0.25, Gamma: 0.10}
}

func r5Phase(n int) Phase {
	return Phase{N: n, Mu: 0.16, Tf: LN{0.020, 0.45}, Ts: HExp{0.020, 0.45, 0.040, 0.340}, TOn: 0.003, Rho0: 0.72, Gamma: 0.65}
}

func r6Phase(n int, rho0 float64) Phase {
	return Phase{N: n, Mu: 0.20, Tf: LN{0.018, 0.35}, Ts: HExp{0.025, 0.35, 0.045, 0.650}, TOn: 0.002, Rho0: rho0, Gamma: 0.05}
}

func gammaPhase(n int) Phase {
	return Phase{N: n, Mu: 0.10, Tf: GammaCV{0.030, 1.10}, Ts: GammaCV{0.030, 1.10}, TOn: 0.0045, Rho0: 0.25, Gamma: 0.10}
}

func single(p Phase, observed bool) Workload {
	return Workload{K: K, Observed: observed, Phases: []Phase{p}}
}

// Regimes returns R1..R11 (and Adv1..Adv7 when adversarial).
func Regimes(adversarial bool) []*Regime {
	r7mu := []float64{0.85, 0.85, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01}
	rs := []*Regime{
		{Name: "R1_HeavyTail_GreyFailure", Desc: "heavy-tailed grey-failure errors (HExp tail 0.7s) over a 20ms LN success path",
			Work: single(r1Phase(2500, 0.700), true)},
		{Name: "R2_FastFail_ErrorInversion", Desc: "32% fast 7ms errors vs dispersed 85ms successes: resets inflate mu_ec",
			Work: single(r2Phase(2500), true)},
		{Name: "R3_LightTail_HighOverhead", Desc: "Erlang (light-tailed) service with 85ms rebind overhead: resets never pay",
			Work: single(r3Phase(2500), true)},
		{Name: "R4_NonStationary_MultiPhase", Desc: "4x1000 requests: grey failure (m2 0.65s) -> R2 inversion -> R3 light tail -> R6 at rho0 0.72",
			Work: Workload{K: K, Observed: true, Phases: []Phase{r1Phase(1000, 0.650), r2Phase(1000), r3Phase(1000), r6Phase(1000, 0.72)}}},
		{Name: "R5_LeakyHighLoad_QueueStress", Desc: "rho0 0.72 with 65% leaky cancellation, observed telemetry",
			Work: single(r5Phase(2500), true)},
		{Name: "R6_HighLoad_PromptCancel", Desc: "rho0 0.75 grey failure with prompt (5% leak) cancellation",
			Work: single(r6Phase(2500, 0.75), true)},
		{Name: "R7_Boundary_StickyReplica", Desc: "replicas 0,1 fail 85% of attempts, replicas 2..7 1%",
			Work: Workload{K: K, Observed: true, Phases: []Phase{{N: 2500, MuReplica: r7mu, Tf: LN{0.020, 0.30},
				Ts: HExp{0.008, 0.50, 0.025, 0.095}, TOn: 0.004, Rho0: 0.25, Gamma: 0.05}}}},
		{Name: "R8_Boundary_CorrelatedOutage", Desc: "Poisson pool-wide brownouts (0.08/s, 450ms): attempts dispatched inside fail late",
			Work: Workload{K: K, Observed: true, Brownout: &Brownout{Rate: 0.08, Dur: 0.450},
				Phases: []Phase{{N: 2500, Mu: 0.18, Tf: LN{0.022, 0.35}, Ts: LN{0.055, 0.35}, TOn: 0.010, Rho0: 0.30, Gamma: 0.30}}}},
		{Name: "R9_Trimodal_DelayedInversion", Desc: "bimodal successes, mostly fast errors plus a 0.9s delayed-error mode",
			Work: one(2500, 0.25, Mixture(0.35, Dist(LN{0.018, 0.20}), 0.65, Dist(LN{0.095, 0.20})),
				Mixture(0.70, Dist(LN{0.008, 0.20}), 0.30, Dist(LN{0.900, 0.25})), 0.004, 0.25, 0.05)},
		{Name: "R10_NoTelemetry_SelfEst", Desc: "R5 without telemetry: self-estimated load and leak",
			Work: single(r5Phase(2500), false)},
		{Name: "R11_NearSeparatrix_OverheadBarrier", Desc: "Gamma CV^2 1.10 just above 1; 4.5ms overhead puts it below the separatrix",
			Work: single(gammaPhase(2500), true)},
	}
	if adversarial {
		rs = append(rs, adversarialRegimes()...)
	}
	attachGates(rs)
	return rs
}

func adversarialRegimes() []*Regime {
	grey := Phase{N: 200, Mu: 0.20, Tf: LN{0.015, 0.3}, Ts: Mixture(0.3, Dist(Unif{0.04, 0.06}), 0.7, Dist(Unif{0.4, 0.8})),
		TOn: 0.002, Rho0: 0.25, Gamma: 0.05}
	inv := Phase{N: 200, Mu: 0.25, Tf: Mixture(0.65, Dist(Unif{0.03, 0.05}), 0.35, Dist(Unif{0.25, 0.45})), Ts: LN{0.008, 0.3},
		TOn: 0.002, Rho0: 0.25, Gamma: 0.05}
	var flips []Phase
	for i := 0; i < 10; i++ {
		if i%2 == 0 {
			flips = append(flips, grey)
		} else {
			flips = append(flips, inv)
		}
	}
	adv1 := Phase{N: 2000, Mu: 0.10, Tf: Expo{0.030}, Ts: Expo{0.030}, TOn: 0.005, Rho0: 0.25, Gamma: 0.10}
	adv2 := gammaPhase(2000)
	rs := []*Regime{
		{Name: "Adv1_PureExp", Desc: "memoryless Exp(30ms) service (CV^2 = 1): no reset can pay",
			Work: single(adv1, true)},
		{Name: "Adv2_NearSeparatrix", Desc: "Gamma CV^2 1.10 with 4.5ms overhead: must not chatter",
			Work: single(adv2, true)},
		{Name: "Adv3_JitterBracketSpike", Desc: "uniform spikes bracketing the jitter band; slow errors 0.6-0.8s",
			Work: one(2500, 0.25, Mixture(0.75, Dist(Unif{0.008, 0.012}), 0.25, Dist(Unif{0.09, 0.11})),
				Mixture(0.78, Dist(Unif{0.015, 0.017}), 0.22, Dist(Unif{0.60, 0.80})), 0.002, 0.25, 0.05)},
		{Name: "Adv4_ExtremeLeakCliff", Desc: "rho0 0.76 with 95% leaky cancellation: resets fall off a cliff",
			Work: one(2500, 0.20, LN{0.020, 0.35}, Mixture(0.40, Dist(Unif{0.04, 0.06}), 0.60, Dist(Unif{0.40, 0.70})), 0.003, 0.76, 0.95)},
		{Name: "Adv5_SubcritFirstOrder", Desc: "65% slow LN(150ms) errors vs tight 10ms successes: first-order sub-critical gain",
			Work: one(2000, 0.65, Unif{0.008, 0.012}, LN{0.150, 0.15}, 0.002, 0.25, 0.05)},
		{Name: "Adv6_EfronLongRun", Desc: "rare fast errors plus 1s slow errors over 4500 requests: Efron tail must not false-block",
			Work: one(4500, 0.20, Unif{0.005, 0.009}, Mixture(0.10, Dist(Unif{0.0035, 0.0045}), 0.90, Dist(Unif{0.95, 1.05})), 0.002, 0.30, 0.10)},
		{Name: "Adv7_RapidFlip200", Desc: "flips every 200 requests between grey failure and error inversion",
			Work: Workload{K: K, Observed: true, Phases: flips}},
	}
	for _, r := range rs {
		r.Adversarial = true
	}
	return rs
}
